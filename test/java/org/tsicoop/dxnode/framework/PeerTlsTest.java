package org.tsicoop.dxnode.framework;

import jakarta.servlet.http.HttpServletRequest;
import org.eclipse.jetty.io.Content;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.server.*;
import org.eclipse.jetty.util.Callback;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.tsicoop.dxnode.jetty.PeerSslContextFactory;
import org.tsicoop.dxnode.registry.RegistryClient;
import org.tsicoop.dxnode.runtime.NodeRuntime;
import org.tsicoop.dxnode.runtime.RuntimeHolder;
import org.tsicoop.dxnode.testsupport.MockRegistry;
import org.tsicoop.dxnode.testsupport.MutableClock;
import org.tsicoop.dxnode.testsupport.TestDb;
import org.tsicoop.dxnode.testsupport.TestProfiles;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/** Mutual TLS between nodes: a real Jetty with the node's TLS settings, and the client a node calls it with. */
class PeerTlsTest {

    @TempDir Path dir;
    private MutableClock clock;
    private MockRegistry registry;
    private NodeRuntime runtime;
    private Server server;
    private String url;
    private final AtomicReference<X509Certificate[]> seen = new AtomicReference<>();

    @BeforeAll static void start() throws Exception { TestDb.start(); }

    @BeforeEach void setUp() throws Exception {
        TestDb.reset();
        clock = MutableClock.at("2026-11-27T10:00:00Z");
        NodeClock.set(clock);
        registry = MockRegistry.w1(clock, dir).environment("production");
        registry.publish();
        try (Connection c = TestDb.connection(); Statement st = c.createStatement()) {
            st.executeUpdate("INSERT INTO node_config (node_id, fqdn, network_port, storage_active_path, storage_archive_path, node_role) "
                    + "VALUES ('df-1', 'df-1.test', 8443, '/a', '/b', 'DF')");
        }
        activate(registry.transportKeys("df-1"));
        runtime = new NodeRuntime(registry.client(RegistryClient.Mode.PRODUCTION), TestProfiles.set("1"), "df-1", "DF");
        runtime.tick();
        assertNull(runtime.lastProblem());
        RuntimeHolder.install(runtime, "https");
        PeerTls.publish();
        startServer();
    }

    @AfterEach void restore() throws Exception {
        if (server != null) server.stop();
        System.getProperties().remove("dx.mtls.identity");
        System.getProperties().remove("dx.mtls.peerKey");
        RuntimeHolder.clear();
        NodeClock.reset();
    }

    // ------------------------------------------------------------ the cases

    @Test
    void aListedPeer_connects_andMayMakePeerCalls_asItselfOnly() throws Exception {
        assertEquals(200, get(peer(registry.transportKeys("cm-b"))));
        assertNotNull(seen.get(), "the server received the client certificate");
        assertNull(PeerTls.checkCaller(request(seen.get()), "cm-b"));
        assertNotNull(PeerTls.checkCaller(request(seen.get()), "cm-a"), "cm-b's certificate does not speak for cm-a");
    }

    @Test
    void aKeyTheRegistryDoesNotList_isRefusedAtConnection() throws Exception {
        KeyPair stranger = MockRegistry.w1(clock, dir).transportKeys("cm-b");
        assertThrows(java.io.IOException.class, () -> get(peer(stranger)));
    }

    @Test
    void noCertificate_mayConnect_butMayNotMakePeerCalls() throws Exception {
        assertEquals(200, get(anyServer()), "the console and client API need no certificate");
        assertNull(seen.get());
        assertNotNull(PeerTls.checkCaller(request(null), "cm-b"));
    }

    @Test
    void aSuspendedPeer_isRefused_onNewAndOpenConnections_withoutARestart() throws Exception {
        HttpClient cm = peer(registry.transportKeys("cm-b"));
        assertEquals(200, get(cm));
        X509Certificate[] held = seen.get();
        registry.suspend("cm-b").publish();
        runtime.refreshNow();
        assertNotNull(PeerTls.checkCaller(request(held), "cm-b"), "a connection already open");
        assertThrows(java.io.IOException.class, () -> get(peer(registry.transportKeys("cm-b"))), "a new connection");
    }

    @Test
    void theCaller_acceptsOnlyTheKeyListedForTheNodeItCalls() throws Exception {
        PeerTls.Identity own = identity(registry.transportKeys("cm-b"));
        byte[] listed = registry.transportKeys("df-1").getPublic().getEncoded();
        assertEquals(200, get(PeerTls.client(own, () -> listed)));
        byte[] another = registry.transportKeys("cm-a").getPublic().getEncoded();
        assertThrows(java.io.IOException.class, () -> get(PeerTls.client(own, () -> another)));
        assertThrows(java.io.IOException.class, () -> get(PeerTls.client(own, () -> null)), "no registry entry");
    }

    @Test
    void outsideProduction_theServerAsksForNoCertificate() throws Exception {
        server.stop();
        server = null;
        startServer(false);
        assertEquals(200, get(anyServer()));
    }

    @Test
    void quickTunnelAddresses_areRecognised() {
        assertTrue(PeerTls.isQuickTunnel("abc-def.trycloudflare.com"));
        assertTrue(PeerTls.isQuickTunnel("ABC.TryCloudflare.com:443"));
        assertFalse(PeerTls.isQuickTunnel("nottrycloudflare.com"));
        assertFalse(PeerTls.isQuickTunnel("node.example.test:8443"));
    }

    // ------------------------------------------------------------ fixtures

    private static String certificatePem(KeyPair kp) throws Exception {
        org.bouncycastle.asn1.x500.X500Name name = new org.bouncycastle.asn1.x500.X500Name("CN=test");
        java.util.Date from = new java.util.Date(System.currentTimeMillis() - 60_000), to = new java.util.Date(System.currentTimeMillis() + 3_600_000);
        org.bouncycastle.cert.X509v3CertificateBuilder b = new org.bouncycastle.cert.X509v3CertificateBuilder(name, java.math.BigInteger.ONE, from, to, name,
                org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded()));
        byte[] der = b.build(new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(kp.getPrivate())).getEncoded();
        return pem("CERTIFICATE", der);
    }

    private static String pem(String label, byte[] der) {
        return "-----BEGIN " + label + "-----\n" + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der) + "\n-----END " + label + "-----\n";
    }

    private static PeerTls.Identity identity(KeyPair kp) throws Exception {
        return PeerTls.identityOf(pem("PRIVATE KEY", kp.getPrivate().getEncoded()), certificatePem(kp));
    }

    private static void activate(KeyPair kp) throws Exception {
        try (Connection c = TestDb.connection(); PreparedStatement ps = c.prepareStatement(
                "INSERT INTO node_certificates (node_config_id, certificate_pem, private_key_pem, is_active, issued_at, expires_at) "
                        + "SELECT config_id, ?, ?, TRUE, NOW(), NOW() + INTERVAL '1 day' FROM node_config")) {
            ps.setString(1, certificatePem(kp));
            ps.setString(2, pem("PRIVATE KEY", kp.getPrivate().getEncoded()));
            assertEquals(1, ps.executeUpdate());
        }
    }

    private static HttpClient peer(KeyPair kp) throws Exception {
        PeerTls.Identity own = identity(kp);
        return PeerTls.client(own, () -> {
            try {
                return org.tsicoop.dxnode.artefact.Jwk.fromJwk(RuntimeHolder.require().client().requireRoutable("df-1").transportPublicKey).getEncoded();
            } catch (Exception e) {
                return null;
            }
        });
    }

    /** A caller with no certificate that does not mind who answers, like curl -k. */
    private static HttpClient anyServer() throws Exception {
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(null, new TrustManager[]{new X509ExtendedTrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String a) {}
            public void checkClientTrusted(X509Certificate[] c, String a, java.net.Socket s) {}
            public void checkClientTrusted(X509Certificate[] c, String a, javax.net.ssl.SSLEngine e) {}
            public void checkServerTrusted(X509Certificate[] c, String a) {}
            public void checkServerTrusted(X509Certificate[] c, String a, java.net.Socket s) {}
            public void checkServerTrusted(X509Certificate[] c, String a, javax.net.ssl.SSLEngine e) {}
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }}, null);
        return HttpClient.newBuilder().sslContext(tls).build();
    }

    private int get(HttpClient client) throws Exception {
        seen.set(null);
        return client.send(HttpRequest.newBuilder(URI.create(url)).build(), HttpResponse.BodyHandlers.ofString()).statusCode();
    }

    private static HttpServletRequest request(X509Certificate[] certificate) {
        return (HttpServletRequest) Proxy.newProxyInstance(PeerTlsTest.class.getClassLoader(), new Class<?>[]{HttpServletRequest.class},
                (p, method, args) -> method.getName().equals("getAttribute") && "jakarta.servlet.request.X509Certificate".equals(args[0]) ? certificate : null);
    }

    private void startServer() throws Exception { startServer(true); }

    private void startServer(boolean production) throws Exception {
        // The keystore the image has, which a node shows only until it has a key of its own.
        Path keystore = dir.resolve("keystore-" + production + ".p12");
        KeyPair dev = MockRegistry.w1(clock, dir).transportKeys("dp-1");
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("jetty", dev.getPrivate(), "changeit".toCharArray(), new java.security.cert.Certificate[]{identity(dev).cert});
        try (var out = java.nio.file.Files.newOutputStream(keystore)) { ks.store(out, "changeit".toCharArray()); }

        PeerSslContextFactory tls = new PeerSslContextFactory(production);
        tls.setKeyStorePath(keystore.toString());
        tls.setKeyStorePassword("changeit");

        server = new Server();
        HttpConfiguration config = new HttpConfiguration();
        SecureRequestCustomizer secure = new SecureRequestCustomizer();
        secure.setSniHostCheck(false);
        config.addCustomizer(secure);
        ServerConnector connector = new ServerConnector(server, new SslConnectionFactory(tls, "http/1.1"), new HttpConnectionFactory(config));
        server.addConnector(connector);
        server.setHandler(new Handler.Abstract() {
            @Override public boolean handle(Request request, Response response, Callback callback) {
                Object data = request.getAttribute(EndPoint.SslSessionData.ATTRIBUTE);
                X509Certificate[] chain = data instanceof EndPoint.SslSessionData ? ((EndPoint.SslSessionData) data).peerCertificates() : null;
                seen.set(chain == null || chain.length == 0 ? null : chain);
                Content.Sink.write(response, true, "ok", callback);
                return true;
            }
        });
        server.start();
        url = "https://localhost:" + connector.getLocalPort() + "/";
    }
}
