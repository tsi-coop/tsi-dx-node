package org.tsicoop.dxnode.framework;

import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.testsupport.MutableClock;
import org.tsicoop.dxnode.testsupport.Pem;
import org.tsicoop.dxnode.testsupport.TestDb;

import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.http.HttpRequest;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Peer authentication regression with a controlled clock (spec group UT-PAU).
 * The node is its own partner here: it signs with its identity key and verifies against the
 * partner row holding the matching public key, which is enough to exercise the unchanged
 * DX-P2P-SIG-V1 scheme and its time window.
 */
class PeerAuthClockTest {

    private static final String BODY = "{\"_func\":\"receive_transfer_stream\",\"sender_node_id\":\"node-a\",\"x\":1}";
    private MutableClock clock;

    @BeforeAll static void start() throws Exception { TestDb.start(); }

    @BeforeEach
    void setUp() throws Exception {
        TestDb.reset();
        clock = MutableClock.at("2026-11-27T10:00:00Z");
        NodeClock.set(clock);

        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        try (Connection c = TestDb.connection()) {
            exec(c, "INSERT INTO node_config (node_id, fqdn, network_port, storage_active_path, storage_archive_path, node_role) " +
                    "VALUES ('node-a', 'node-a.test', 8080, '/tmp/a', '/tmp/b', 'DF')");
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO node_certificates (node_config_id, private_key_pem, is_active) " +
                    "SELECT config_id, ?, TRUE FROM node_config")) {
                ps.setString(1, Pem.privateKey(kp.getPrivate()));
                ps.executeUpdate();
            }
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO partners (node_id, name, fqdn, public_key_pem, public_key_fingerprint, status) " +
                    "VALUES ('node-a', 'self', 'node-a.test', ?, 'fp-a', 'Active')")) {
                ps.setString(1, Pem.publicKey(kp.getPublic()));
                ps.executeUpdate();
            }
        }
    }

    @AfterEach void restore() { NodeClock.reset(); }

    private static void exec(Connection c, String sql) throws Exception {
        try (PreparedStatement ps = c.prepareStatement(sql)) { ps.executeUpdate(); }
    }

    private HttpRequest signed() {
        return PeerAuth.sign(HttpRequest.newBuilder().uri(URI.create("http://node-a.test/x"))
                .POST(HttpRequest.BodyPublishers.ofString(BODY)), BODY, null).build();
    }

    private static HttpServletRequest asServletRequest(HttpRequest r) {
        Map<String, Object> attrs = new HashMap<>();
        return (HttpServletRequest) Proxy.newProxyInstance(PeerAuthClockTest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class}, (p, m, a) -> {
                    switch (m.getName()) {
                        case "getHeader": return r.headers().firstValue((String) a[0]).orElse(null);
                        case "setAttribute": attrs.put((String) a[0], a[1]); return null;
                        case "getAttribute": return attrs.get((String) a[0]);
                        default: return null;
                    }
                });
    }

    /** UT-PAU-01: a valid signature is accepted. */
    @Test
    void peerAuth_validSignature_isAccepted() {
        assertNull(PeerAuth.verify(asServletRequest(signed()), "receive_transfer_stream", BODY));
    }

    /** UT-PAU-03: inside the plus or minus 5 minute window is accepted; outside is refused, on controlled time. */
    @Test
    void peerAuth_timestampInsideWindow_accepted_andOutsideWindow_refused() {
        HttpRequest atNine = signed();                       // signed at 10:00:00
        clock.advance(Duration.ofMinutes(4));
        assertNull(PeerAuth.verify(asServletRequest(atNine), "receive_transfer_stream", BODY), "4 minutes old is inside the window");

        HttpRequest second = signed();                       // signed at 10:04:00
        clock.advance(Duration.ofMinutes(6));
        assertNotNull(PeerAuth.verify(asServletRequest(second), "receive_transfer_stream", BODY), "6 minutes old is outside the window");
    }

    /** UT-PAU-04: a request id can be used once. */
    @Test
    void peerAuth_requestIdReused_isRefused() {
        HttpRequest r = signed();
        assertNull(PeerAuth.verify(asServletRequest(r), "receive_transfer_stream", BODY));
        assertNotNull(PeerAuth.verify(asServletRequest(r), "receive_transfer_stream", BODY));
    }

    /** UT-PAU-02: a tampered body is refused. */
    @Test
    void peerAuth_tamperedBody_isRefused() {
        assertNotNull(PeerAuth.verify(asServletRequest(signed()), "receive_transfer_stream", BODY.replace("\"x\":1", "\"x\":2")));
    }

    /** UT-PRT-07: there is no unsigned bootstrap any more. Every peer call without a valid signature is refused. */
    @Test
    void peerAuth_unsignedCalls_areRefused_includingTheFormerBootstrapFunctions() {
        HttpRequest unsigned = HttpRequest.newBuilder().uri(URI.create("http://node-a.test/x")).POST(HttpRequest.BodyPublishers.ofString(BODY)).build();
        for (String func : new String[]{"probe", "receive_partnership_proposal", "receive_transfer_stream", "receive_sync_request"}) {
            String reason = PeerAuth.verify(asServletRequest(unsigned), func, BODY);
            assertNotNull(reason, func);
            assertTrue(reason.contains("not signed"), reason);
        }
    }

    @Test
    void peerAuth_signerNotInThePartnerTable_orInactive_isRefused() throws Exception {
        HttpRequest r = signed();
        try (Connection c = TestDb.connection()) { exec(c, "UPDATE partners SET status = 'Inactive'"); }
        assertNotNull(PeerAuth.verify(asServletRequest(r), "receive_transfer_stream", BODY), "inactive (registry says suspended)");
        try (Connection c = TestDb.connection()) { exec(c, "DELETE FROM partners"); }
        assertNotNull(PeerAuth.verify(asServletRequest(signed()), "receive_transfer_stream", BODY), "not listed at all");
    }

    /** UT-PAU-05: a request addressed to another node is refused. */
    @Test
    void peerAuth_requestForAnotherNode_isRefused() {
        HttpRequest r = PeerAuth.sign(HttpRequest.newBuilder().uri(URI.create("http://node-a.test/x"))
                .POST(HttpRequest.BodyPublishers.ofString(BODY)), BODY, "some-other-node").build();
        assertNotNull(PeerAuth.verify(asServletRequest(r), "receive_transfer_stream", BODY));
    }

    /** UT-PAU-06: the body's sender_node_id must be the signer. */
    @Test
    void peerAuth_bodySenderThatIsNotTheSigner_isRefused() {
        String body = BODY.replace("node-a", "node-z");
        HttpRequest r = PeerAuth.sign(HttpRequest.newBuilder().uri(URI.create("http://node-a.test/x"))
                .POST(HttpRequest.BodyPublishers.ofString(body)), body, null).build();
        assertNotNull(PeerAuth.verify(asServletRequest(r), "receive_transfer_stream", body));
    }

    /** UT-PRT-06: the service named in the signed envelope is covered by the body hash; changing it after signing breaks verification. */
    @Test
    void peerAuth_changingTheEnvelopeServiceAfterSigning_failsVerification() {
        String body = "{\"_func\":\"receive_transfer_stream\",\"sender_node_id\":\"node-a\",\"file_data\":\"{\\\"service\\\":\\\"relay.consent.decision\\\"}\"}";
        HttpRequest r = PeerAuth.sign(HttpRequest.newBuilder().uri(URI.create("http://node-a.test/x"))
                .POST(HttpRequest.BodyPublishers.ofString(body)), body, null).build();
        String tampered = body.replace("relay.consent.decision", "cm.consent.withdraw");
        assertNotNull(PeerAuth.verify(asServletRequest(r), "receive_transfer_stream", tampered));
        assertNull(PeerAuth.verify(asServletRequest(PeerAuth.sign(HttpRequest.newBuilder().uri(URI.create("http://node-a.test/x"))
                .POST(HttpRequest.BodyPublishers.ofString(body)), body, null).build()), "receive_transfer_stream", body), "the untouched body still verifies");
    }

    /** UT-PRT-05: no DPDP-* headers on the node binding. A stray one is ignored: it neither helps nor hurts, and it cannot stand in for what the signed body says. */
    @Test
    void peerAuth_strayDpdpHeaders_areIgnored_neverTrusted() {
        HttpRequest withStray = PeerAuth.sign(HttpRequest.newBuilder().uri(URI.create("http://node-a.test/x"))
                .POST(HttpRequest.BodyPublishers.ofString(BODY)), BODY, null)
                .header("DPDP-Service", "cm.consent.withdraw").header("DPDP-Pack", "x").header("DPDP-Seq", "9").build();
        assertNull(PeerAuth.verify(asServletRequest(withStray), "receive_transfer_stream", BODY), "a stray header does not break a valid signature");

        String tampered = BODY.replace("\"x\":1", "\"x\":2");
        HttpRequest forged = PeerAuth.sign(HttpRequest.newBuilder().uri(URI.create("http://node-a.test/x"))
                .POST(HttpRequest.BodyPublishers.ofString(BODY)), BODY, null)
                .header("DPDP-Service", "anything").build();
        assertNotNull(PeerAuth.verify(asServletRequest(forged), "receive_transfer_stream", tampered), "a stray header cannot vouch for a changed body");
    }

    /** Defect 4: the signature is checked over the body as received, so Windows line endings verify. */
    @Test
    void peerAuth_bodyWithCrLfLineEndings_isReadAsSent_andVerifies() {
        for (String body : new String[]{
                "{\r\n  \"_func\": \"receive_transfer_stream\",\r\n  \"sender_node_id\": \"node-a\"\r\n}",
                "{\r  \"_func\": \"receive_transfer_stream\", \"sender_node_id\": \"node-a\"\r}\r\n",
                "{\n  \"_func\": \"receive_transfer_stream\", \"sender_node_id\": \"node-a\"\n}"}) {
            HttpRequest signed = PeerAuth.sign(HttpRequest.newBuilder().uri(URI.create("http://node-a.test/x"))
                    .POST(HttpRequest.BodyPublishers.ofString(body)), body, null).build();
            HttpServletRequest received = receiving(signed, body);
            InputProcessor.processInput(received, null);
            String read = (String) received.getAttribute(InputProcessor.REQUEST_DATA);
            org.junit.jupiter.api.Assertions.assertEquals(body, read, "nothing is rewritten on the way in");
            assertNull(PeerAuth.verify(received, "receive_transfer_stream", read));
        }
    }

    private static HttpServletRequest receiving(HttpRequest r, String body) {
        HttpServletRequest headers = asServletRequest(r);
        return (HttpServletRequest) Proxy.newProxyInstance(PeerAuthClockTest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class}, (p, m, a) -> m.getName().equals("getReader")
                        ? new java.io.BufferedReader(new java.io.StringReader(body))
                        : m.invoke(headers, a));
    }
}
