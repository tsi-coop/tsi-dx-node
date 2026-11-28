package org.tsicoop.dxnode.framework;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.testsupport.TestDb;

import java.sql.Connection;
import java.sql.Statement;
import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Spec group UT-AUD (C12): the audit and trace export. */
class AuditExportTest {

    private static final UUID CONTRACT = UUID.fromString("11111111-1111-1111-1111-111111111111");

    @BeforeAll static void start() throws Exception { TestDb.start(); }

    @BeforeEach void seed() throws Exception {
        TestDb.reset();
        exec("INSERT INTO node_config (config_id, node_id, fqdn, network_port, storage_active_path, storage_archive_path, node_role) VALUES ('00000000-0000-0000-0000-000000000001', 'node-x', 'x.example', 8080, '/a', '/b', 'DF')");
        exec("INSERT INTO data_contracts (contract_id, name, receiver_node_id, schema_definition, metadata, pii_fields, interaction_type, status) "
                + "VALUES ('" + CONTRACT + "', 'c', 'peer', '{}'::jsonb, '{\"format\":\"json\"}'::jsonb, '{}', 'sync', 'Active')");
        exec("INSERT INTO sync_audit_log (contract_id, idempotency_key, request_payload, response_payload, sender_node_id, receiver_node_id, duration_ms, status, timestamp, trace_id) "
                + "VALUES ('" + CONTRACT + "', 'k1', '{\"secret\":\"PAYLOAD-MARKER\"}'::jsonb, '{\"secret\":\"PAYLOAD-MARKER\"}'::jsonb, 'node-x', 'peer', 120, 'SUCCESS', '2026-11-20T10:00:05Z', 't-one')");
        exec("INSERT INTO sync_audit_log (contract_id, idempotency_key, sender_node_id, receiver_node_id, duration_ms, status, timestamp, trace_id) "
                + "VALUES ('" + CONTRACT + "', 'k2', 'node-x', 'peer', 5, 'ERROR', '2026-11-20T10:00:09Z', 't-two')");
        exec("INSERT INTO data_transfers (contract_id, sender_node_id, receiver_node_id, file_name, file_size_bytes, file_checksum, sequence_number, message_timestamp, status, start_time, trace_id) "
                + "VALUES ('" + CONTRACT + "', 'node-x', 'peer', 'f.json', 2, 'GOVERNED:x', 0, NOW(), 'Delivered', '2026-11-20T10:00:01Z', 't-one')");
        exec("INSERT INTO audit_logs (event_type, severity, actor_type, actor_id, entity_type, details, timestamp) "
                + "VALUES ('TRANSFER_FAILED', 'ERROR', 'SYSTEM', 'TRANSFER_ENGINE', 'TRANSFER', '{\"trace_id\":\"t-one\",\"attempts\":3}'::jsonb, '2026-11-20T10:00:07Z')");
        exec("INSERT INTO audit_logs (event_type, severity, actor_type, actor_id, entity_type, details, timestamp) "
                + "VALUES ('CONTRACT_CREATED', 'INFO', 'USER', 'admin', 'CONTRACT', '{}'::jsonb, '2026-11-21T10:00:00Z')");
    }

    private static void exec(String sql) throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement()) { st.executeUpdate(sql); }
    }

    private static JSONArray events(JSONObject doc) { return (JSONArray) doc.get("events"); }

    @Test void aTraceGivesEverythingThatCarriesItOldestFirst() throws Exception {
        JSONObject doc = AuditExport.build("t-one", null, null, 0, "test", "DF");
        assertEquals("0.4-provisional", doc.get("export_version"));
        assertEquals("node-x", doc.get("node_id"));
        assertEquals("test", doc.get("mode"));
        assertEquals(3L, doc.get("event_count"));
        assertEquals(false, doc.get("truncated"));
        assertEquals("transfer", ((JSONObject) events(doc).get(0)).get("source"));
        assertEquals("sync_call", ((JSONObject) events(doc).get(1)).get("source"));
        assertEquals("audit_event", ((JSONObject) events(doc).get(2)).get("source"));
        assertEquals("TRANSFER_FAILED", ((JSONObject) events(doc).get(2)).get("event_type"));
    }

    @Test void otherTracesAreNotIncluded() throws Exception {
        String text = AuditExport.build("t-two", null, null, 0, "test", "DF").toJSONString();
        assertTrue(text.contains("k2"));
        assertFalse(text.contains("k1"));
        assertFalse(text.contains("f.json"));
    }

    @Test void payloadsAreNeverExported() throws Exception {
        assertFalse(AuditExport.build("t-one", null, null, 0, "test", "DF").toJSONString().contains("PAYLOAD-MARKER"));
        assertFalse(AuditExport.build(null, Instant.parse("2026-11-01T00:00:00Z"), null, 0, "test", "DF").toJSONString().contains("PAYLOAD-MARKER"));
    }

    @Test void aTimeRangeGivesEverythingInIt() throws Exception {
        JSONObject doc = AuditExport.build(null, Instant.parse("2026-11-20T00:00:00Z"), Instant.parse("2026-11-21T00:00:00Z"), 0, "production", "DP");
        assertEquals(4L, doc.get("event_count"), "2 sync calls, 1 transfer, 1 failure event on the 20th; the 21st is excluded");
        assertEquals("production", doc.get("mode"));
        assertFalse(doc.toJSONString().contains("CONTRACT_CREATED"));
    }

    @Test void theLimitCutsTheOldestKeptAndSaysSo() throws Exception {
        JSONObject doc = AuditExport.build(null, Instant.parse("2026-11-01T00:00:00Z"), null, 2, "test", "DF");
        assertEquals(2L, doc.get("event_count"));
        assertEquals(true, doc.get("truncated"));
        assertEquals("transfer", ((JSONObject) events(doc).get(0)).get("source"));
    }

    @Test void aRequestWithNoTraceAndNoRangeIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> AuditExport.build(null, null, null, 0, "test", "DF"));
        assertThrows(IllegalArgumentException.class, () -> AuditExport.build("bad id!", null, null, 0, "test", "DF"));
        assertThrows(IllegalArgumentException.class, () -> AuditExport.build(null, Instant.parse("2026-11-21T00:00:00Z"), Instant.parse("2026-11-20T00:00:00Z"), 0, "test", "DF"));
    }
}
