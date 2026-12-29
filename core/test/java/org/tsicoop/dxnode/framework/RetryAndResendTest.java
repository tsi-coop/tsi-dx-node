package org.tsicoop.dxnode.framework;

import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.tsicoop.dxnode.delivery.RetryPolicy;
import org.tsicoop.dxnode.testsupport.MutableClock;
import org.tsicoop.dxnode.testsupport.TestDb;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Duration;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Spec UT-REL-01 to 04 (C6): configured retry, default unchanged, a final failure is a stored event, resend. Real database, controlled clock. */
class RetryAndResendTest {

    private static final UUID CONTRACT = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final TransferEngine ENGINE = TransferEngine.getInstance();
    @TempDir Path storage;
    private MutableClock clock;

    @BeforeAll static void start() throws Exception { TestDb.start(); }

    @BeforeEach void setUp() throws Exception {
        TestDb.reset();
        clock = MutableClock.at("2026-11-27T10:00:00Z");
        NodeClock.set(clock);
        exec("INSERT INTO node_config (node_id, fqdn, network_port, storage_active_path, storage_archive_path, node_role) "
                + "VALUES ('me', 'me.test', 8080, '" + storage + "/', '/tmp/arch', 'DF')");
        exec("INSERT INTO data_contracts (contract_id, name, receiver_node_id, schema_definition, metadata, pii_fields, interaction_type, status) "
                + "VALUES ('" + CONTRACT + "', 'c', 'peer', '{}'::jsonb, '{\"format\":\"json\"}'::jsonb, '{}', 'async', 'Active')");
    }
    @AfterEach void restore() { NodeClock.reset(); }

    private static void exec(String sql) throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement()) { st.executeUpdate(sql); }
    }
    private static String scalar(String sql) throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) { return rs.next() ? rs.getString(1) : null; }
    }

    private UUID transfer(String status, int retryCount, boolean withFile, String sender) throws Exception {
        UUID t = UUID.randomUUID();
        String file = "f-" + t + ".json";
        if (withFile) Files.writeString(storage.resolve(file), "{}");
        exec("INSERT INTO data_transfers (transfer_id, contract_id, sender_node_id, receiver_node_id, file_name, file_size_bytes, file_checksum, sequence_number, message_timestamp, status, retry_count) "
                + "VALUES ('" + t + "', '" + CONTRACT + "', '" + sender + "', 'peer', '" + file + "', 2, 'GOVERNED:x', 0, NOW(), '" + status + "', " + retryCount + ")");
        return t;
    }

    private static RetryPolicy policy(String retry) throws Exception {
        return RetryPolicy.fromMetadata((JSONObject) new JSONParser().parse("{\"retry\":" + retry + "}"));
    }

    private long secondsUntilNextRetry(UUID t) throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT next_retry_at FROM data_transfers WHERE transfer_id = '" + t + "'")) {
            assertTrue(rs.next());
            return Duration.between(clock.instant(), rs.getTimestamp(1).toInstant()).getSeconds();
        }
    }

    /** UT-REL-01: the contract's attempts and schedule are honoured, and the last failure is final. */
    @Test
    void configuredRetry_followsTheSchedule_andFailsAfterTheConfiguredAttempts() throws Exception {
        RetryPolicy p = policy("{\"attempts\":3,\"schedule_seconds\":[10,20]}");
        UUID t = transfer("Processing", 0, true, "me");

        ENGINE.retryOrFail(t, 0, "Peer unreachable", p);
        assertEquals("Pending", scalar("SELECT status FROM data_transfers WHERE transfer_id = '" + t + "'"));
        assertEquals("1", scalar("SELECT retry_count FROM data_transfers WHERE transfer_id = '" + t + "'"));
        assertEquals(10, secondsUntilNextRetry(t));

        ENGINE.retryOrFail(t, 1, "Peer unreachable", p);
        assertEquals(20, secondsUntilNextRetry(t));
        assertTrue(scalar("SELECT error_message FROM data_transfers WHERE transfer_id = '" + t + "'").contains("attempt 2 of 3"));

        ENGINE.retryOrFail(t, 2, "Peer unreachable", p);                          // the third try failed: out of tries
        assertEquals("Failed", scalar("SELECT status FROM data_transfers WHERE transfer_id = '" + t + "'"));
        assertEquals("3", scalar("SELECT retry_count FROM data_transfers WHERE transfer_id = '" + t + "'"));
    }

    /** UT-REL-02: unconfigured, five tries and the same waits as 0.3. */
    @Test
    void defaultRetry_isUnchanged_fiveTries_30s_2m_8m_32m() throws Exception {
        UUID t = transfer("Processing", 0, true, "me");
        long[] expected = {30, 120, 480, 1920};
        for (int prev = 0; prev < 4; prev++) {
            ENGINE.retryOrFail(t, prev, "Peer returned HTTP 503", RetryPolicy.defaults());
            assertEquals("Pending", scalar("SELECT status FROM data_transfers WHERE transfer_id = '" + t + "'"), "try " + (prev + 1));
            assertEquals(expected[prev], secondsUntilNextRetry(t));
        }
        ENGINE.retryOrFail(t, 4, "Peer returned HTTP 503", RetryPolicy.defaults());
        assertEquals("Failed", scalar("SELECT status FROM data_transfers WHERE transfer_id = '" + t + "'"));
        assertEquals("5", scalar("SELECT retry_count FROM data_transfers WHERE transfer_id = '" + t + "'"));
    }

    /** UT-REL-03: a final failure is a stored audit event with the attempt count, never silent. */
    @Test
    void finalFailure_isAStoredEvent_withTheAttemptCount_andTheReason() throws Exception {
        UUID t = transfer("Processing", 2, true, "me");      // two tries have already failed
        ENGINE.retryOrFail(t, 2, "Peer unreachable: ConnectException", policy("{\"attempts\":3}"));
        assertEquals("1", scalar("SELECT count(*) FROM audit_logs WHERE event_type = 'TRANSFER_FAILED' AND entity_id = '" + t + "'"));
        assertEquals("ERROR", scalar("SELECT severity FROM audit_logs WHERE entity_id = '" + t + "'"));
        JSONObject d = (JSONObject) new JSONParser().parse(scalar("SELECT details::text FROM audit_logs WHERE entity_id = '" + t + "'"));
        assertEquals(3L, d.get("attempts"));
        assertEquals(Boolean.TRUE, d.get("final"));
        assertEquals("peer", d.get("receiver_node_id"));
        assertTrue(d.get("reason").toString().contains("gave up after 3 attempts"), d.toString());
        assertTrue(d.get("reason").toString().contains("ConnectException"));
    }

    /** UT-REL-09 (async): the final-failure event carries the transfer's trace id, so it can be found with the rest of the trace. */
    @Test
    void finalFailureEvent_carriesTheTraceId() throws Exception {
        UUID t = transfer("Processing", 0, true, "me");
        exec("UPDATE data_transfers SET trace_id = 'trace-7731' WHERE transfer_id = '" + t + "'");
        ENGINE.failFinal(t, "Peer Rejected Protocol: HTTP 400");
        JSONObject d = (JSONObject) new JSONParser().parse(scalar("SELECT details::text FROM audit_logs WHERE entity_id = '" + t + "' AND event_type = 'TRANSFER_FAILED'"));
        assertEquals("trace-7731", d.get("trace_id"));
    }

    @Test
    void failuresThatAreNotRetried_alsoLeaveAnEvent_countingTheTry() throws Exception {
        UUID t = transfer("Processing", 0, true, "me");
        ENGINE.failFinal(t, "Peer Rejected Protocol: HTTP 400 Contract Violation");
        JSONObject d = (JSONObject) new JSONParser().parse(scalar("SELECT details::text FROM audit_logs WHERE entity_id = '" + t + "' AND event_type = 'TRANSFER_FAILED'"));
        assertEquals(1L, d.get("attempts"), "the one try that was made");
        assertEquals("Failed", scalar("SELECT status FROM data_transfers WHERE transfer_id = '" + t + "'"));
        assertNull(scalar("SELECT next_retry_at FROM data_transfers WHERE transfer_id = '" + t + "'"));
    }

    /** UT-REL-04: a Failed item can be resent, and starts again with a fresh set of tries. */
    @Test
    void resend_putsAFailedTransferBackToPending_withFreshTries_andLeavesAnEvent() throws Exception {
        UUID t = transfer("Failed", 5, true, "me");
        exec("UPDATE data_transfers SET error_message = 'Peer unreachable (gave up after 5 attempts)', end_time = NOW() WHERE transfer_id = '" + t + "'");
        JSONObject out = ENGINE.resend(t, null, "admin@example.org");
        assertEquals("Pending", out.get("status"));
        assertEquals("Pending", scalar("SELECT status FROM data_transfers WHERE transfer_id = '" + t + "'"));
        assertEquals("0", scalar("SELECT retry_count FROM data_transfers WHERE transfer_id = '" + t + "'"));
        assertNull(scalar("SELECT error_message FROM data_transfers WHERE transfer_id = '" + t + "'"));
        assertNull(scalar("SELECT next_retry_at FROM data_transfers WHERE transfer_id = '" + t + "'"), "due at once");
        JSONObject d = (JSONObject) new JSONParser().parse(scalar("SELECT details::text FROM audit_logs WHERE event_type = 'TRANSFER_RESENT' AND entity_id = '" + t + "'"));
        assertTrue(d.get("previous_error").toString().contains("gave up"));
        assertEquals("admin@example.org", scalar("SELECT actor_id FROM audit_logs WHERE event_type = 'TRANSFER_RESENT'"));
    }

    @Test
    void resend_refusesWhatCannotBeResent() throws Exception {
        for (String status : new String[]{"Pending", "Processing", "Delivered", "Received"}) {
            UUID t = transfer(status, 0, true, "me");
            assertTrue(assertThrows(IllegalStateException.class, () -> ENGINE.resend(t, null, "a")).getMessage().contains("Only a Failed transfer"), status);
        }
        UUID gone = transfer("Failed", 5, false, "me");
        assertTrue(assertThrows(IllegalStateException.class, () -> ENGINE.resend(gone, null, "a")).getMessage().contains("staged payload"));
        UUID theirs = transfer("Failed", 5, true, "peer");
        assertTrue(assertThrows(IllegalStateException.class, () -> ENGINE.resend(theirs, null, "a")).getMessage().contains("sending node"));
        UUID purged = transfer("Failed", 5, true, "me");
        exec("UPDATE data_transfers SET retention_status = 'Purged' WHERE transfer_id = '" + purged + "'");
        assertThrows(IllegalStateException.class, () -> ENGINE.resend(purged, null, "a"));
        assertThrows(IllegalArgumentException.class, () -> ENGINE.resend(UUID.randomUUID(), null, "a"), "no such transfer");
    }

    @Test
    void resend_byAnApplication_needsAuthorisationOnTheContract() throws Exception {
        UUID app = UUID.randomUUID(), other = UUID.randomUUID();
        exec("INSERT INTO apps (id, name, status) VALUES ('" + app + "', 'a', 'ACTIVE'), ('" + other + "', 'b', 'ACTIVE')");
        exec("INSERT INTO app_contracts (app_id, contract_id) VALUES ('" + app + "', '" + CONTRACT + "')");
        UUID t = transfer("Failed", 5, true, "me");
        assertThrows(IllegalArgumentException.class, () -> ENGINE.resend(t, other, "app:b"), "not authorised: no such transfer for it");
        assertEquals("Failed", scalar("SELECT status FROM data_transfers WHERE transfer_id = '" + t + "'"));
        assertEquals("Pending", ENGINE.resend(t, app, "app:a").get("status"));
    }

    @Test
    void resend_twice_secondIsRefused_soThereIsOneEffect() throws Exception {
        UUID t = transfer("Failed", 5, true, "me");
        ENGINE.resend(t, null, "a");
        assertThrows(IllegalStateException.class, () -> ENGINE.resend(t, null, "a"));
        assertEquals("1", scalar("SELECT count(*) FROM audit_logs WHERE event_type = 'TRANSFER_RESENT'"));
    }
}
