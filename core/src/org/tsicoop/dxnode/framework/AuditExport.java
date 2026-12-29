package org.tsicoop.dxnode.framework;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Audit and trace export (C12): the node's own records of a piece of work, in one document, oldest first. One trace id
 * gives the sync calls, async transfers, arrivals and audit events that carry it; a time range gives the lot for
 * that period. Payloads are never exported: only who, what, when, how long and with what result.
 *
 * The document format is the node's own and is marked {@code export_version: "0.4-provisional"}: the specification's
 * trace schema has not been supplied, so the field names may change to match it.
 */
public final class AuditExport {

    public static final String VERSION = "0.4-provisional";
    public static final int DEFAULT_LIMIT = 5000, MAX_LIMIT = 20000;

    private AuditExport() {}

    /**
     * @param traceId optional trace id; when set, only records carrying it
     * @param from    optional inclusive lower bound
     * @param to      optional exclusive upper bound
     * @param limit   at most this many events (the oldest first); the document says when it was cut
     */
    public static JSONObject build(String traceId, Instant from, Instant to, int limit, String mode, String role) throws Exception {
        if ((traceId == null || traceId.isEmpty()) && from == null && to == null)
            throw new IllegalArgumentException("Give a trace_id, or a time range (from and/or to).");
        if (traceId != null && !traceId.isEmpty() && !traceId.matches("^[A-Za-z0-9._:-]{1,64}$"))
            throw new IllegalArgumentException("trace_id must be 1 to 64 letters, digits or . _ : - .");
        if (from != null && to != null && !from.isBefore(to)) throw new IllegalArgumentException("from must be before to.");
        int cap = limit <= 0 ? DEFAULT_LIMIT : Math.min(limit, MAX_LIMIT);

        List<JSONObject> events = new ArrayList<>();
        String nodeId = null;
        PoolDB pool = new PoolDB(); Connection c = null;
        try {
            c = pool.getConnection();
            nodeId = one(c, "SELECT node_id FROM node_config LIMIT 1");
            sync(c, traceId, from, to, cap + 1, events);
            transfers(c, traceId, from, to, cap + 1, events);
            arrivals(c, traceId, from, to, cap + 1, events);
            auditEvents(c, traceId, from, to, cap + 1, events);
        } finally { pool.cleanup(null, null, c); }

        events.sort(Comparator.comparing((JSONObject e) -> (String) e.get("time")).thenComparing(e -> String.valueOf(e.get("source"))));
        boolean truncated = events.size() > cap;
        if (truncated) events = new ArrayList<>(events.subList(0, cap));

        JSONArray arr = new JSONArray(); arr.addAll(events);
        JSONObject filter = new JSONObject();
        filter.put("trace_id", traceId == null || traceId.isEmpty() ? null : traceId);
        filter.put("from", from == null ? null : from.toString());
        filter.put("to", to == null ? null : to.toString());
        JSONObject doc = new JSONObject();
        doc.put("export_version", VERSION);
        doc.put("node_id", nodeId);
        doc.put("node_role", role);
        doc.put("mode", mode);
        doc.put("exported_at", NodeClock.now().toString());
        doc.put("filter", filter);
        doc.put("truncated", truncated);
        doc.put("event_count", (long) events.size());
        doc.put("events", arr);
        return doc;
    }

    // ---- sources

    private static void sync(Connection c, String trace, Instant from, Instant to, int lim, List<JSONObject> out) throws SQLException {
        Where w = new Where("timestamp", "trace_id", trace, from, to);
        try (PreparedStatement ps = c.prepareStatement("SELECT log_id, contract_id, idempotency_key, sender_node_id, receiver_node_id, duration_ms, " +
                "status, error_detail, timestamp, trace_id FROM sync_audit_log" + w.sql + " ORDER BY timestamp LIMIT ?")) {
            int i = w.bind(ps); ps.setInt(i, lim);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    JSONObject e = event("sync_call", rs.getTimestamp("timestamp"), rs.getString("trace_id"));
                    e.put("log_id", rs.getString("log_id")); e.put("contract_id", rs.getString("contract_id"));
                    e.put("idempotency_key", rs.getString("idempotency_key"));
                    e.put("sender_node_id", rs.getString("sender_node_id")); e.put("receiver_node_id", rs.getString("receiver_node_id"));
                    e.put("duration_ms", rs.getObject("duration_ms")); e.put("status", rs.getString("status"));
                    e.put("error_detail", rs.getString("error_detail"));
                    out.add(e);
                }
            }
        }
    }

    private static void transfers(Connection c, String trace, Instant from, Instant to, int lim, List<JSONObject> out) throws SQLException {
        Where w = new Where("start_time", "trace_id", trace, from, to);
        try (PreparedStatement ps = c.prepareStatement("SELECT transfer_id, contract_id, sender_node_id, receiver_node_id, file_name, file_size_bytes, " +
                "file_checksum, status, error_message, retry_count, start_time, end_time, trace_id FROM data_transfers" + w.sql + " ORDER BY start_time LIMIT ?")) {
            int i = w.bind(ps); ps.setInt(i, lim);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    JSONObject e = event("transfer", rs.getTimestamp("start_time"), rs.getString("trace_id"));
                    e.put("transfer_id", rs.getString("transfer_id")); e.put("contract_id", rs.getString("contract_id"));
                    e.put("sender_node_id", rs.getString("sender_node_id")); e.put("receiver_node_id", rs.getString("receiver_node_id"));
                    e.put("file_name", rs.getString("file_name")); e.put("file_size_bytes", rs.getObject("file_size_bytes"));
                    e.put("file_checksum", rs.getString("file_checksum")); e.put("status", rs.getString("status"));
                    e.put("error_message", rs.getString("error_message")); e.put("attempts", rs.getObject("retry_count"));
                    Timestamp end = rs.getTimestamp("end_time"); e.put("ended", end == null ? null : end.toInstant().toString());
                    out.add(e);
                }
            }
        }
    }

    private static void arrivals(Connection c, String trace, Instant from, Instant to, int lim, List<JSONObject> out) throws SQLException {
        Where w = new Where("received_at", "trace_id", trace, from, to);
        try (PreparedStatement ps = c.prepareStatement("SELECT transfer_id, contract_id, sender_node_id, file_name, file_size_bytes, received_at, " +
                "acknowledged_at, webhook_status, webhook_attempts, trace_id FROM app_arrivals" + w.sql + " ORDER BY received_at LIMIT ?")) {
            int i = w.bind(ps); ps.setInt(i, lim);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    JSONObject e = event("arrival", rs.getTimestamp("received_at"), rs.getString("trace_id"));
                    e.put("transfer_id", rs.getString("transfer_id")); e.put("contract_id", rs.getString("contract_id"));
                    e.put("sender_node_id", rs.getString("sender_node_id")); e.put("file_name", rs.getString("file_name"));
                    e.put("file_size_bytes", rs.getObject("file_size_bytes"));
                    Timestamp ack = rs.getTimestamp("acknowledged_at"); e.put("acknowledged", ack == null ? null : ack.toInstant().toString());
                    e.put("webhook_status", rs.getString("webhook_status")); e.put("webhook_attempts", rs.getObject("webhook_attempts"));
                    out.add(e);
                }
            }
        }
    }

    /** Audit events: by trace id only when their details carry one; otherwise by time. */
    private static void auditEvents(Connection c, String trace, Instant from, Instant to, int lim, List<JSONObject> out) throws Exception {
        Where w = new Where("timestamp", null, null, from, to);
        String sql = "SELECT log_id, timestamp, event_type, severity, actor_type, actor_id, entity_type, entity_id, details FROM audit_logs" + w.sql;
        if (trace != null && !trace.isEmpty()) sql += (w.sql.isEmpty() ? " WHERE" : " AND") + " details->>'trace_id' = ?";
        try (PreparedStatement ps = c.prepareStatement(sql + " ORDER BY timestamp LIMIT ?")) {
            int i = w.bind(ps);
            if (trace != null && !trace.isEmpty()) ps.setString(i++, trace);
            ps.setInt(i, lim);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    JSONObject e = event("audit_event", rs.getTimestamp("timestamp"), null);
                    e.put("log_id", rs.getString("log_id")); e.put("event_type", rs.getString("event_type"));
                    e.put("severity", rs.getString("severity")); e.put("actor_type", rs.getString("actor_type"));
                    e.put("actor_id", rs.getString("actor_id")); e.put("entity_type", rs.getString("entity_type"));
                    e.put("entity_id", rs.getString("entity_id"));
                    String d = rs.getString("details");
                    e.put("details", d == null ? new JSONObject() : new JSONParser().parse(d));
                    out.add(e);
                }
            }
        }
    }

    // ---- helpers

    private static JSONObject event(String source, Timestamp at, String trace) {
        JSONObject e = new JSONObject();
        e.put("source", source);
        e.put("time", at == null ? "" : at.toInstant().toString());
        if (trace != null) e.put("trace_id", trace);
        return e;
    }

    private static String one(Connection c, String sql) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(sql); ResultSet rs = ps.executeQuery()) { return rs.next() ? rs.getString(1) : null; }
    }

    /** A WHERE clause over a time column, and optionally a trace column, with its parameters. */
    private static final class Where {
        final String sql; final List<Object> args = new ArrayList<>();
        Where(String timeCol, String traceCol, String trace, Instant from, Instant to) {
            StringBuilder b = new StringBuilder();
            if (traceCol != null && trace != null && !trace.isEmpty()) { b.append(b.length() == 0 ? " WHERE " : " AND ").append(traceCol).append(" = ?"); args.add(trace); }
            if (from != null) { b.append(b.length() == 0 ? " WHERE " : " AND ").append(timeCol).append(" >= ?"); args.add(Timestamp.from(from)); }
            if (to != null)   { b.append(b.length() == 0 ? " WHERE " : " AND ").append(timeCol).append(" < ?");  args.add(Timestamp.from(to)); }
            sql = b.toString();
        }
        int bind(PreparedStatement ps) throws SQLException {
            int i = 1;
            for (Object a : args) ps.setObject(i++, a);
            return i;
        }
    }
}
