package org.tsicoop.dxnode.inbound;

import com.sun.net.httpserver.HttpServer;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.framework.NodeClock;
import org.tsicoop.dxnode.testsupport.MutableClock;
import org.tsicoop.dxnode.testsupport.TestDb;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Spec group UT-INB: inbound delivery to the application (C5). A real database, a controlled clock, a real local HTTP server for webhooks. */
class ArrivalsTest {

    private static final UUID CONTRACT = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID OTHER_CONTRACT = UUID.fromString("22222222-2222-2222-2222-222222222222");
    private MutableClock clock;
    private UUID appA, appB, appOther;
    private final HttpClient http = HttpClient.newHttpClient();

    @BeforeAll static void start() throws Exception { TestDb.start(); }

    @BeforeEach void setUp() throws Exception {
        TestDb.reset();
        clock = MutableClock.at("2026-11-27T10:00:00Z");
        NodeClock.set(clock);
        for (UUID c : new UUID[]{CONTRACT, OTHER_CONTRACT}) {
            exec("INSERT INTO data_contracts (contract_id, name, receiver_node_id, schema_definition, metadata, pii_fields, interaction_type, status) "
                    + "VALUES ('" + c + "', 'c-" + c.toString().substring(0, 2) + "', 'n', '{}'::jsonb, '{\"format\":\"json\"}'::jsonb, '{}', 'async', 'Active')");
        }
        appA = newApp("app-a", "ACTIVE", CONTRACT);
        appB = newApp("app-b", "ACTIVE", CONTRACT);
        appOther = newApp("app-other", "ACTIVE", OTHER_CONTRACT);
    }
    @AfterEach void restore() { NodeClock.reset(); }

    private static void exec(String sql) throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement()) { st.executeUpdate(sql); }
    }

    private static String scalar(String sql) throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) { return rs.next() ? rs.getString(1) : null; }
    }

    private UUID newApp(String name, String status, UUID contract) throws Exception {
        UUID id = UUID.randomUUID();
        exec("INSERT INTO apps (id, name, status) VALUES ('" + id + "', '" + name + "', '" + status + "')");
        exec("INSERT INTO app_contracts (app_id, contract_id) VALUES ('" + id + "', '" + contract + "')");
        return id;
    }

    private static UUID arrive(UUID contract, String file) throws Exception {
        UUID t = UUID.randomUUID();
        Arrivals.record(t, contract, "sender-node", file, 100);
        return t;
    }

    private static List<Long> seqs(JSONObject collected) {
        List<Long> out = new ArrayList<>();
        for (Object o : (JSONArray) collected.get("arrivals")) out.add((Long) ((JSONObject) o).get("arrival_seq"));
        return out;
    }

    // ------------------------------------------------------------------ recording

    @Test
    void record_reachesEveryAuthorisedActiveApplication_andNoOtherApp() throws Exception {
        newApp("app-off", "DISABLED", CONTRACT);
        UUID t = arrive(CONTRACT, "a.json");
        assertEquals(1, ((JSONArray) Arrivals.collect(appA, 0, 10).get("arrivals")).size());
        assertEquals(1, ((JSONArray) Arrivals.collect(appB, 0, 10).get("arrivals")).size());
        assertEquals(0, ((JSONArray) Arrivals.collect(appOther, 0, 10).get("arrivals")).size(), "not authorised on this contract");
        assertEquals("2", scalar("SELECT count(*) FROM app_arrivals WHERE transfer_id = '" + t + "'"), "the inactive app got none");
    }

    /** UT-INB-05: a sender retry of the same transfer is one arrival, not two. */
    @Test
    void record_theSameTransferTwice_isOneArrival() throws Exception {
        UUID t = UUID.randomUUID();
        Arrivals.record(t, CONTRACT, "sender-node", "a.json", 100);
        assertEquals(0, Arrivals.record(t, CONTRACT, "sender-node", "a.json", 100));
        assertEquals(1, ((JSONArray) Arrivals.collect(appA, 0, 10).get("arrivals")).size());
    }

    // ------------------------------------------------------------------ collect and acknowledge

    /** UT-INB-01 */
    @Test
    void collect_returnsArrivalsInOrder_andTheCursorPages_butOnlyAcknowledgeRemoves() throws Exception {
        for (int i = 1; i <= 5; i++) arrive(CONTRACT, "f" + i + ".json");
        JSONObject first = Arrivals.collect(appA, 0, 2);
        List<Long> s1 = seqs(first);
        assertEquals(2, s1.size());
        assertTrue(s1.get(0) < s1.get(1), "oldest first");
        assertEquals("f1.json", ((JSONObject) ((JSONArray) first.get("arrivals")).get(0)).get("file_name"));

        JSONObject second = Arrivals.collect(appA, (Long) first.get("next_cursor"), 10);
        assertEquals(3, seqs(second).size(), "the cursor pages on; it does not remove anything");
        assertEquals(5, seqs(Arrivals.collect(appA, 0, 10)).size(), "without acknowledging, all five are still there");

        assertEquals(2, Arrivals.acknowledge(appA, s1));
        List<Long> rest = seqs(Arrivals.collect(appA, 0, 10));
        assertEquals(3, rest.size());
        assertFalse(rest.contains(s1.get(0)), "each arrival is returned once after acknowledge");
    }

    /** UT-INB-02: a crash before acknowledge redelivers. */
    @Test
    void unacknowledgedArrivals_areRedelivered_afterACrashBeforeAcknowledge() throws Exception {
        arrive(CONTRACT, "a.json");
        List<Long> firstRun = seqs(Arrivals.collect(appA, 0, 10));
        // the application dies here, having collected but not acknowledged; on restart it asks again from the start
        assertEquals(firstRun, seqs(Arrivals.collect(appA, 0, 10)));
        Arrivals.acknowledge(appA, firstRun);
        assertTrue(seqs(Arrivals.collect(appA, 0, 10)).isEmpty());
    }

    @Test
    void acknowledge_isScopedToTheApplication_andIdempotent() throws Exception {
        arrive(CONTRACT, "a.json");
        List<Long> ids = seqs(Arrivals.collect(appA, 0, 10));
        assertEquals(0, Arrivals.acknowledge(appOther, ids), "another application cannot acknowledge it");
        assertEquals(1, seqs(Arrivals.collect(appA, 0, 10)).size());
        assertEquals(1, Arrivals.acknowledge(appA, ids));
        assertEquals(0, Arrivals.acknowledge(appA, ids), "a repeat changes nothing");
        assertEquals(1, seqs(Arrivals.collect(appB, 0, 10)).size(), "app-b has its own copy, unaffected");
        assertEquals(0, Arrivals.acknowledge(appA, List.of()));
    }

    @Test
    void collect_limitIsHonoured_andCapped() throws Exception {
        for (int i = 0; i < 3; i++) arrive(CONTRACT, "f" + i);
        assertEquals(1, seqs(Arrivals.collect(appA, 0, 1)).size());
        assertEquals(3, seqs(Arrivals.collect(appA, 0, 0)).size(), "no limit given means the default");
        assertEquals(3, seqs(Arrivals.collect(appA, 0, 100000)).size());
    }

    // ------------------------------------------------------------------ webhook

    private static final class Hook {
        final HttpServer server; final List<String> bodies = new CopyOnWriteArrayList<>(); final List<String> signatures = new CopyOnWriteArrayList<>();
        final AtomicInteger status = new AtomicInteger(200);
        Hook() throws IOException {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/hook", ex -> {
                bodies.add(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                signatures.add(String.valueOf(ex.getRequestHeaders().getFirst("X-DX-Signature")));
                ex.sendResponseHeaders(status.get(), -1);
                ex.close();
            });
            server.start();
        }
        String url() { return "http://127.0.0.1:" + server.getAddress().getPort() + "/hook"; }
        void stop() { server.stop(0); }
    }

    private void webhook(UUID app, String url, String secret) throws Exception {
        exec("UPDATE apps SET webhook_url = '" + url + "', webhook_secret = '" + secret + "' WHERE id = '" + app + "'");
    }

    /** UT-INB-03 */
    @Test
    void webhook_success_deliversOnce_withASignatureTheApplicationCanCheck() throws Exception {
        Hook h = new Hook();
        try {
            webhook(appA, h.url(), "s3cret");
            arrive(CONTRACT, "a.json");
            assertEquals("Pending", scalar("SELECT webhook_status FROM app_arrivals WHERE app_id = '" + appA + "'"));
            assertEquals("None", scalar("SELECT webhook_status FROM app_arrivals WHERE app_id = '" + appB + "'"), "app-b has no webhook");

            assertEquals(1, Arrivals.dispatchDue(http));
            assertEquals(1, h.bodies.size());
            assertEquals("sha256=" + Arrivals.sign("s3cret", h.bodies.get(0)), h.signatures.get(0));
            assertTrue(h.bodies.get(0).contains("\"event\":\"arrival\""));
            assertEquals("Delivered", scalar("SELECT webhook_status FROM app_arrivals WHERE app_id = '" + appA + "'"));

            assertEquals(0, Arrivals.dispatchDue(http), "not sent again");
            assertEquals(1, h.bodies.size());
            assertEquals(1, seqs(Arrivals.collect(appA, 0, 10)).size(), "the webhook is a nudge; the arrival still waits for acknowledge");
        } finally { h.stop(); }
    }

    /** UT-INB-04: a webhook that is down loses nothing; it is retried, and the failure is visible. */
    @Test
    void webhook_failure_keepsTheArrival_retriesWithBackoff_andThenDelivers() throws Exception {
        Hook h = new Hook();
        try {
            h.status.set(500);
            webhook(appA, h.url(), "s3cret");
            arrive(CONTRACT, "a.json");

            assertEquals(1, Arrivals.dispatchDue(http));
            assertEquals("Pending", scalar("SELECT webhook_status FROM app_arrivals WHERE app_id = '" + appA + "'"));
            assertEquals("1", scalar("SELECT webhook_attempts FROM app_arrivals WHERE app_id = '" + appA + "'"));
            assertEquals("HTTP 500", scalar("SELECT webhook_last_error FROM app_arrivals WHERE app_id = '" + appA + "'"));
            assertEquals(1, seqs(Arrivals.collect(appA, 0, 10)).size(), "the arrival is not lost");

            assertEquals(0, Arrivals.dispatchDue(http), "the retry is not due yet");
            clock.advance(Duration.ofSeconds(31));
            h.status.set(200);
            assertEquals(1, Arrivals.dispatchDue(http));
            assertEquals("Delivered", scalar("SELECT webhook_status FROM app_arrivals WHERE app_id = '" + appA + "'"));
            assertEquals("2", scalar("SELECT webhook_attempts FROM app_arrivals WHERE app_id = '" + appA + "'"));
            assertEquals(2, h.bodies.size(), "delivered at least once; the application must tolerate a repeat");
        } finally { h.stop(); }
    }

    @Test
    void webhook_unreachable_isRecorded_andGivesUpVisiblyAfterTheLimit_withoutLosingTheArrival() throws Exception {
        Hook h = new Hook();
        String dead = h.url();
        h.stop();                                                    // nothing listens any more
        webhook(appA, dead, "s3cret");
        arrive(CONTRACT, "a.json");
        for (int i = 0; i < Arrivals.MAX_WEBHOOK_ATTEMPTS; i++) {
            assertEquals(1, Arrivals.dispatchDue(http), "attempt " + (i + 1));
            clock.advance(Duration.ofHours(2));
        }
        assertEquals("Failed", scalar("SELECT webhook_status FROM app_arrivals WHERE app_id = '" + appA + "'"));
        assertEquals(String.valueOf(Arrivals.MAX_WEBHOOK_ATTEMPTS), scalar("SELECT webhook_attempts FROM app_arrivals WHERE app_id = '" + appA + "'"));
        assertNotNull(scalar("SELECT webhook_last_error FROM app_arrivals WHERE app_id = '" + appA + "'"));
        assertEquals(0, Arrivals.dispatchDue(http), "no more attempts");
        assertEquals(1, seqs(Arrivals.collect(appA, 0, 10)).size(), "still collectable");
    }

    @Test
    void webhook_isNotSentForAnArrivalAlreadyAcknowledged() throws Exception {
        Hook h = new Hook();
        try {
            webhook(appA, h.url(), "s3cret");
            arrive(CONTRACT, "a.json");
            Arrivals.acknowledge(appA, seqs(Arrivals.collect(appA, 0, 10)));
            assertEquals(0, Arrivals.dispatchDue(http));
            assertTrue(h.bodies.isEmpty());
        } finally { h.stop(); }
    }

    @Test
    void webhook_backoff_is30s_2m_8m_32m_thenAnHour() {
        assertEquals(30, Arrivals.backoffSeconds(1));
        assertEquals(120, Arrivals.backoffSeconds(2));
        assertEquals(480, Arrivals.backoffSeconds(3));
        assertEquals(1920, Arrivals.backoffSeconds(4));
        assertEquals(3600, Arrivals.backoffSeconds(5));
        assertEquals(3600, Arrivals.backoffSeconds(7));
    }

    /** UT-REL-09 (async): the sender's trace id reaches the application on collect and in the webhook notice. */
    @Test
    void traceId_travelsToTheApplication_onCollect_andInTheWebhook() throws Exception {
        Hook h = new Hook();
        try {
            webhook(appA, h.url(), "s3cret");
            UUID t = UUID.randomUUID();
            Arrivals.record(t, CONTRACT, "sender-node", "a.json", 100, "trace-7731");
            Arrivals.record(UUID.randomUUID(), CONTRACT, "sender-node", "b.json", 100);          // no trace given
            JSONArray got = (JSONArray) Arrivals.collect(appA, 0, 10).get("arrivals");
            assertEquals("trace-7731", ((JSONObject) got.get(0)).get("trace_id"));
            assertNull(((JSONObject) got.get(1)).get("trace_id"));
            Arrivals.dispatchDue(http);
            assertTrue(h.bodies.stream().anyMatch(b -> b.contains("\"trace_id\":\"trace-7731\"")), h.bodies.toString());
        } finally { h.stop(); }
    }
}
