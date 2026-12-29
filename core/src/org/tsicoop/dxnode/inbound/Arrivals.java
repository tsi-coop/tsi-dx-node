package org.tsicoop.dxnode.inbound;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.tsicoop.dxnode.framework.NodeClock;
import org.tsicoop.dxnode.framework.PoolDB;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Inbound delivery to the application (C5).
 *
 * An arrival is one received async transfer for one application authorised on its contract. The application
 * {@link #collect}s it and {@link #acknowledge}s it by id. An arrival that is not acknowledged is returned again, so
 * a crash between collecting and acknowledging loses nothing. The same transfer arriving twice (the sender retried)
 * is one arrival.
 *
 * A webhook is an optional nudge, delivered at least once with a signed body and retried with backoff. It is a hint:
 * the arrival is held in the table either way, so a dead webhook never loses data, and a failed webhook is visible
 * on the row (status, attempts, last error).
 */
public final class Arrivals {

    public static final int MAX_WEBHOOK_ATTEMPTS = 8;
    public static final int DEFAULT_LIMIT = 50, MAX_LIMIT = 200;

    private Arrivals() {}

    /**
     * Records a received transfer for every active application authorised on the contract. Safe to call again for the
     * same transfer: nothing is added twice.
     */
    public static int record(UUID transferId, UUID contractId, String senderNodeId, String fileName, long sizeBytes) throws SQLException {
        return record(transferId, contractId, senderNodeId, fileName, sizeBytes, null);
    }

    /** As above; {@code traceId} (C9) is the sender's trace id, passed on to the application so it can continue the trace. */
    public static int record(UUID transferId, UUID contractId, String senderNodeId, String fileName, long sizeBytes, String traceId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection c = null; PreparedStatement ps = null;
        try {
            c = pool.getConnection();
            ps = c.prepareStatement(
                "INSERT INTO app_arrivals (app_id, transfer_id, contract_id, sender_node_id, file_name, file_size_bytes, received_at, trace_id, webhook_status) " +
                "SELECT ac.app_id, ?, ?, ?, ?, ?, ?, ?, CASE WHEN a.webhook_url IS NULL OR a.webhook_url = '' THEN 'None' ELSE 'Pending' END " +
                "FROM app_contracts ac JOIN apps a ON a.id = ac.app_id " +
                "WHERE ac.contract_id = ? AND a.status = 'ACTIVE' " +
                "ON CONFLICT (app_id, transfer_id) DO NOTHING");
            ps.setObject(1, transferId);
            ps.setObject(2, contractId);
            ps.setString(3, senderNodeId);
            ps.setString(4, fileName);
            ps.setLong(5, sizeBytes);
            ps.setTimestamp(6, NodeClock.timestamp());
            ps.setString(7, traceId);
            ps.setObject(8, contractId);
            return ps.executeUpdate();
        } finally { pool.cleanup(null, ps, c); }
    }

    /**
     * The application's oldest unacknowledged arrivals after {@code cursor} (0 for the start), at most {@code limit}.
     * {@code next_cursor} is the sequence of the last arrival returned. The cursor only pages; nothing leaves the
     * queue until it is acknowledged.
     */
    public static JSONObject collect(UUID appId, long cursor, int limit) throws SQLException {
        int n = limit <= 0 ? DEFAULT_LIMIT : Math.min(limit, MAX_LIMIT);
        PoolDB pool = new PoolDB(); Connection c = null; PreparedStatement ps = null; ResultSet rs = null;
        JSONArray arr = new JSONArray();
        long last = cursor;
        try {
            c = pool.getConnection();
            ps = c.prepareStatement(
                "SELECT a.arrival_seq, a.transfer_id, a.contract_id, d.name AS contract_name, a.sender_node_id, a.file_name, " +
                "a.file_size_bytes, a.received_at, a.trace_id FROM app_arrivals a JOIN data_contracts d ON d.contract_id = a.contract_id " +
                "WHERE a.app_id = ? AND a.acknowledged_at IS NULL AND a.arrival_seq > ? ORDER BY a.arrival_seq ASC LIMIT ?");
            ps.setObject(1, appId); ps.setLong(2, cursor); ps.setInt(3, n);
            rs = ps.executeQuery();
            while (rs.next()) {
                JSONObject o = new JSONObject();
                o.put("arrival_seq", rs.getLong("arrival_seq"));
                o.put("transfer_id", rs.getString("transfer_id"));
                o.put("contract_id", rs.getString("contract_id"));
                o.put("contract_name", rs.getString("contract_name"));
                o.put("sender_node_id", rs.getString("sender_node_id"));
                o.put("file_name", rs.getString("file_name"));
                o.put("file_size_bytes", rs.getLong("file_size_bytes"));
                o.put("received_at", rs.getTimestamp("received_at").toInstant().toString());
                o.put("trace_id", rs.getString("trace_id"));
                arr.add(o);
                last = rs.getLong("arrival_seq");
            }
        } finally { pool.cleanup(rs, ps, c); }
        JSONObject out = new JSONObject();
        out.put("arrivals", arr);
        out.put("count", arr.size());
        out.put("next_cursor", last);
        return out;
    }

    /**
     * Acknowledges arrivals by sequence number. Only this application's own unacknowledged arrivals are affected, so
     * a repeat, or an id that belongs to another application, changes nothing. There is deliberately no "up to"
     * form: sequence numbers can commit out of order, and acknowledging a range could drop an arrival never seen.
     *
     * @return how many arrivals were acknowledged by this call
     */
    public static int acknowledge(UUID appId, List<Long> arrivalSeqs) throws SQLException {
        if (arrivalSeqs == null || arrivalSeqs.isEmpty()) return 0;
        PoolDB pool = new PoolDB(); Connection c = null; PreparedStatement ps = null;
        try {
            c = pool.getConnection();
            Array ids = c.createArrayOf("bigint", arrivalSeqs.toArray());
            ps = c.prepareStatement("UPDATE app_arrivals SET acknowledged_at = ? WHERE app_id = ? AND acknowledged_at IS NULL AND arrival_seq = ANY(?)");
            ps.setTimestamp(1, NodeClock.timestamp());
            ps.setObject(2, appId);
            ps.setArray(3, ids);
            return ps.executeUpdate();
        } finally { pool.cleanup(null, ps, c); }
    }

    // ------------------------------------------------------------------------------------------ webhook

    /**
     * Sends every webhook that is due, once each. A 2xx answer marks it Delivered. Anything else, or no answer,
     * schedules a retry with backoff (30 s, 2 min, 8 min, ... up to an hour); after {@link #MAX_WEBHOOK_ATTEMPTS}
     * the webhook is marked Failed. The arrival stays collectable in every case.
     *
     * @return how many webhooks were attempted
     */
    public static int dispatchDue(HttpClient http) throws SQLException {
        List<Object[]> due = new ArrayList<>();
        PoolDB pool = new PoolDB(); Connection c = null; PreparedStatement ps = null; ResultSet rs = null;
        try {
            c = pool.getConnection();
            ps = c.prepareStatement(
                "SELECT a.arrival_seq, a.transfer_id, a.contract_id, a.sender_node_id, a.file_name, a.file_size_bytes, a.received_at, a.trace_id, " +
                "a.webhook_attempts, p.webhook_url, p.webhook_secret FROM app_arrivals a JOIN apps p ON p.id = a.app_id " +
                "WHERE a.webhook_status = 'Pending' AND a.acknowledged_at IS NULL AND (a.webhook_next_attempt_at IS NULL OR a.webhook_next_attempt_at <= ?) " +
                "ORDER BY a.arrival_seq ASC LIMIT 50");
            ps.setTimestamp(1, NodeClock.timestamp());
            rs = ps.executeQuery();
            while (rs.next()) {
                JSONObject body = new JSONObject();
                body.put("event", "arrival");
                body.put("arrival_seq", rs.getLong("arrival_seq"));
                body.put("transfer_id", rs.getString("transfer_id"));
                body.put("contract_id", rs.getString("contract_id"));
                body.put("sender_node_id", rs.getString("sender_node_id"));
                body.put("file_name", rs.getString("file_name"));
                body.put("file_size_bytes", rs.getLong("file_size_bytes"));
                body.put("received_at", rs.getTimestamp("received_at").toInstant().toString());
                body.put("trace_id", rs.getString("trace_id"));
                due.add(new Object[]{rs.getLong("arrival_seq"), rs.getInt("webhook_attempts"), rs.getString("webhook_url"), rs.getString("webhook_secret"), body.toJSONString()});
            }
        } finally { pool.cleanup(rs, ps, c); }

        for (Object[] d : due) {
            long seq = (Long) d[0]; int attempts = (Integer) d[1]; String url = (String) d[2], secret = (String) d[3], body = (String) d[4];
            String error = send(http, url, secret, seq, attempts + 1, body);
            record(seq, attempts + 1, error);
        }
        return due.size();
    }

    /** @return null on success, otherwise a short description of what went wrong */
    private static String send(HttpClient http, String url, String secret, long seq, int attempt, String body) {
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder().uri(URI.create(url)).timeout(Duration.ofSeconds(5))
                    .header("Content-Type", "application/json").header("X-DX-Delivery", seq + "-" + attempt);
            if (secret != null && !secret.isEmpty()) b.header("X-DX-Signature", "sha256=" + sign(secret, body));
            HttpResponse<Void> r = http.send(b.POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.discarding());
            return r.statusCode() >= 200 && r.statusCode() < 300 ? null : "HTTP " + r.statusCode();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return "interrupted";
        } catch (Exception e) {
            return e.getClass().getSimpleName() + ": " + e.getMessage();
        }
    }

    private static void record(long seq, int attempts, String error) throws SQLException {
        String status; Timestamp next = null;
        if (error == null) status = "Delivered";
        else if (attempts >= MAX_WEBHOOK_ATTEMPTS) status = "Failed";
        else { status = "Pending"; next = NodeClock.timestampAfterMillis(backoffSeconds(attempts) * 1000L); }
        PoolDB pool = new PoolDB(); Connection c = null; PreparedStatement ps = null;
        try {
            c = pool.getConnection();
            ps = c.prepareStatement("UPDATE app_arrivals SET webhook_status = ?, webhook_attempts = ?, webhook_next_attempt_at = ?, webhook_last_error = ? WHERE arrival_seq = ?");
            ps.setString(1, status); ps.setInt(2, attempts); ps.setTimestamp(3, next); ps.setString(4, error); ps.setLong(5, seq);
            ps.executeUpdate();
        } finally { pool.cleanup(null, ps, c); }
    }

    /** 30 s, 2 min, 8 min, 32 min, then one hour. */
    static long backoffSeconds(int attempts) { return Math.min(3600L, 30L * (long) Math.pow(4, Math.max(0, attempts - 1))); }

    /** HMAC-SHA256 of the body, hex, with the application's webhook secret. The application recomputes it to authenticate the call. */
    public static String sign(String secret, String body) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        StringBuilder sb = new StringBuilder();
        for (byte x : mac.doFinal(body.getBytes(StandardCharsets.UTF_8))) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
