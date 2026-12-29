package org.tsicoop.dxnode.framework;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SpecVersion;
import com.networknt.schema.ValidationMessage;
import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.*;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.stream.Collectors;

/**
 * Orchestration engine for P2P Data Transfers.
 * REVISED: Implements P2P Replay Protection via cryptographic sequence numbers and timestamps.
 * Enforces L1 (Structural) and L2 (PII) Governance for JSON and CSV.
 */
public class TransferEngine implements ServletContextListener {

    private static TransferEngine instance;
    private ScheduledExecutorService scheduler;
    private ExecutorService transferPool;
    private final HttpClient httpClient;
    private final ObjectMapper mapper = new ObjectMapper();
    
    private static final String P2P_HEADER = "X-DX-P2P-HANDSHAKE";
    private static final String P2P_TOKEN = "DX-P2P-PROTOCOL-V1";
    private static final int MAX_CONCURRENT_TRANSFERS = 10;
    
    // Freshness window for replay protection (e.g., 5 minutes)
    private static final long FRESHNESS_THRESHOLD_MS = 300000; 

    public TransferEngine() {
        this.httpClient = P2PClient.build(Duration.ofSeconds(60), HttpClient.Redirect.NORMAL);
    }

    public static synchronized TransferEngine getInstance() {
        if (instance == null) instance = new TransferEngine();
        return instance;
    }

    @Override
    public void contextInitialized(ServletContextEvent sce) {
        System.out.println("[TransferEngine] Initializing Governed JSON/CSV Orchestration with Replay Protection...");
        instance = this;
        transferPool = Executors.newFixedThreadPool(MAX_CONCURRENT_TRANSFERS);
        scheduler = Executors.newSingleThreadScheduledExecutor();
        JWTUtil.assertConfigured();
        scheduler.scheduleAtFixedRate(this::pollAndProcessPending, 15, 30, TimeUnit.SECONDS);
        long maintenanceSeconds = 3600;
        try { maintenanceSeconds = Long.parseLong(System.getenv().getOrDefault("TSI_DX_NODE_MAINTENANCE_SECONDS", "3600")); } catch (NumberFormatException ignored) {}
        scheduler.scheduleAtFixedRate(() -> {
            try { runMaintenance(); } catch (Exception e) { System.err.println("[TransferEngine] Maintenance failed: " + e.getMessage()); }
        }, 120, Math.max(60, maintenanceSeconds), TimeUnit.SECONDS);
    }

    public void startTransfer(UUID transferId) {
        if (transferPool != null && !transferPool.isShutdown()) {
            transferPool.submit(() -> executeTransferSequence(transferId));
        }
    }

    private void pollAndProcessPending() {
        ensureSchema();
        if (!schemaReady) return;
        Connection conn = null; PreparedStatement pstmt = null; ResultSet rs = null; PoolDB pool = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            String sql = "SELECT transfer_id FROM data_transfers WHERE status = 'Pending' " +
                         "AND (next_retry_at IS NULL OR next_retry_at <= ?) " +
                         "ORDER BY start_time ASC LIMIT 20";
            pstmt = conn.prepareStatement(sql);
            pstmt.setTimestamp(1, NodeClock.timestamp());
            rs = pstmt.executeQuery();
            while (rs.next()) {
                startTransfer(UUID.fromString(rs.getString("transfer_id")));
            }
        } catch (Exception e) {
            System.err.println("[TransferEngine] Polling failed: " + e.getMessage());
        } finally {
            try { if (pool != null) pool.cleanup(rs, pstmt, conn); } catch (Exception ignored) {}
        }
    }

    /** One lock per (contract, receiver): sequence numbers are allocated and consumed in send order. */
    private final ConcurrentHashMap<String, java.util.concurrent.locks.ReentrantLock> laneLocks = new ConcurrentHashMap<>();

    private void executeTransferSequence(UUID tid) {
        ensureSchema();
        Connection conn = null; PreparedStatement pstmt = null; ResultSet rs = null; PoolDB pool = null;
        java.util.concurrent.locks.ReentrantLock lane = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();

            // Claim the transfer atomically so the poller and the initiating request never both run it.
            pstmt = conn.prepareStatement(
                "UPDATE data_transfers SET status = 'Processing' WHERE transfer_id = ? AND status = 'Pending'");
            pstmt.setObject(1, tid);
            int claimed = pstmt.executeUpdate();
            pstmt.close();
            if (claimed == 0) return;

            String sql = "SELECT t.*, p.fqdn, cfg.storage_active_path, " +
                         "c.schema_definition, c.pii_fields, c.metadata as contract_metadata " +
                         "FROM data_transfers t " +
                         "JOIN partners p ON t.receiver_node_id = p.node_id " +
                         "JOIN data_contracts c ON t.contract_id = c.contract_id " +
                         "CROSS JOIN (SELECT storage_active_path FROM node_config LIMIT 1) cfg " +
                         "WHERE t.transfer_id = ?";
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, tid);
            rs = pstmt.executeQuery();

            if (!rs.next()) {
                failFinal(tid, "Receiver is not a registered partner or the contract no longer exists.");
                return;
            }

            final String targetFqdn = rs.getString("fqdn");
            final String fileName = rs.getString("file_name");
            final String contractId = rs.getString("contract_id");
            final String receiverNodeId = rs.getString("receiver_node_id");
            final String activePath = rs.getString("storage_active_path");
            final String checksum = rs.getString("file_checksum");
            final int attempt = rs.getInt("retry_count");

            final String senderNodeId = rs.getString("sender_node_id");
            JSONParser parser = new JSONParser();
            final JSONObject schemaDef = (JSONObject) parser.parse(rs.getString("schema_definition"));
            final JSONObject metadata = (JSONObject) parser.parse(rs.getString("contract_metadata"));
            final String format = metadata.get("format") != null ? metadata.get("format").toString().toLowerCase() : "json";
            // How this contract's transfers are retried (C6): its own setting, else five tries over about 43 minutes.
            final org.tsicoop.dxnode.delivery.RetryPolicy policy = org.tsicoop.dxnode.delivery.RetryPolicy.fromMetadata(metadata);

            // Role lock, enforcement point 3 (send): the receiver must be routable in the registry and a role this node may call.
            // A refusal is final and visible. A registry that is missing or expired is temporary, so the transfer is retried.
            try {
                org.tsicoop.dxnode.runtime.Gates.beforeSend(receiverNodeId);
            } catch (org.tsicoop.dxnode.role.RoleException refused) {
                failFinal(tid, refused.getMessage());
                return;
            } catch (org.tsicoop.dxnode.registry.RegistryException refused) {
                if (org.tsicoop.dxnode.registry.RegistryException.REGISTRY_EXPIRED.equals(refused.code())
                        || org.tsicoop.dxnode.registry.RegistryException.REGISTRY_UNAVAILABLE.equals(refused.code())) {
                    retryOrFail(tid, attempt, refused.getMessage(), policy);
                } else {
                    failFinal(tid, refused.getMessage());
                }
                return;
            }

            // 1. Read the staged file
            Path filePath = PayloadStore.locate(activePath, tid, fileName);
            if (!Files.exists(filePath)) { failFinal(tid, "Staged payload missing."); return; }
            byte[] fileBytes = Files.readAllBytes(filePath);

            // 2. Apply governance once. A retry finds the file already governed and must not transform it again.
            if (checksum == null || !checksum.startsWith("GOVERNED:")) {
                try {
                    fileBytes = applyGovernance(fileBytes, format, schemaDef, metadata);
                    Files.write(filePath, fileBytes);
                    markGoverned(conn, tid, fileBytes);
                } catch (Exception ge) {
                    failFinal(tid, "Governance Error: " + ge.getMessage());
                    return;
                }
            }

            // 3. Sequence, send and record under the lane lock so numbers go out in order and never collide.
            lane = laneLocks.computeIfAbsent(contractId + "|" + receiverNodeId, k -> new java.util.concurrent.locks.ReentrantLock());
            lane.lock();

            long nextSequence = getNextOutboundSequence(conn, UUID.fromString(contractId), receiverNodeId);
            Timestamp messageTimestamp = NodeClock.timestamp();

            JSONObject payload = new JSONObject();
            payload.put("_func", "receive_transfer_stream");
            payload.put("transfer_id", tid.toString());
            payload.put("contract_id", contractId);
            payload.put("sender_node_id", senderNodeId);
            payload.put("file_name", fileName);
            payload.put("file_data", Base64.encodeToString(fileBytes));
            payload.put("sequence_number", nextSequence);
            payload.put("message_timestamp", messageTimestamp.toInstant().toString());
            if (rs.getString("trace_id") != null) payload.put("trace_id", rs.getString("trace_id"));   // C9: the same id on the receiver

            String targetUrl = org.tsicoop.dxnode.runtime.RuntimeHolder.peerBaseUrl(targetFqdn) + "/api/admin/transfers";

            HttpResponse<String> response;
            try {
                response = post(targetUrl, payload.toJSONString(), receiverNodeId);
                if (refusedTimestampFormat(response.statusCode(), response.body())) {
                    // A v0.4 peer reads only its own local-time form. It stored nothing, so send the same transfer again.
                    System.err.println("[TransferEngine] " + receiverNodeId + " does not read RFC 3339 timestamps; resending " + tid + " in the v0.4 form.");
                    payload.put("message_timestamp", messageTimestamp.toString());
                    response = post(targetUrl, payload.toJSONString(), receiverNodeId);
                }
            } catch (IOException | InterruptedException io) {
                if (io instanceof InterruptedException) Thread.currentThread().interrupt();
                retryOrFail(tid, attempt, "Peer unreachable: " + io.getClass().getSimpleName() + ": " + io.getMessage(), policy);
                return;
            }

            int code = response.statusCode();
            if (code >= 200 && code < 300) {
                saveSequenceMetadata(conn, tid, nextSequence, messageTimestamp);
                updateStatus(tid, "Delivered", null);
            } else if (code >= 500 || code == 429 || code == 408) {
                retryOrFail(tid, attempt, "Peer returned HTTP " + code, policy);
            } else {
                failFinal(tid, "Peer Rejected Protocol: HTTP " + code + " " + abbreviate(response.body()));
            }

        } catch (Exception e) {
            failFinal(tid, "System Error: " + e.getMessage());
            e.printStackTrace();
        } finally {
            if (lane != null && lane.isHeldByCurrentThread()) lane.unlock();
            try { if (pool != null) pool.cleanup(rs, pstmt, conn); } catch (Exception ignored) {}
        }
    }

    private HttpResponse<String> post(String url, String body, String receiverNodeId) throws Exception {
        HttpRequest request = PeerAuth.sign(HttpRequest.newBuilder().uri(URI.create(url))
                .header(P2P_HEADER, P2P_TOKEN)
                .header("Content-Type", "application/json")
                .header("X-DX-FUNCTION", "receive_transfer_stream")
                .POST(HttpRequest.BodyPublishers.ofString(body)), body, receiverNodeId)
                .build();
        return httpClient.send(request, HttpResponse.BodyHandlers.ofString());
    }

    /** True for the answer a v0.4 node gives to an RFC 3339 timestamp (the message of {@link Timestamp#valueOf}). */
    static boolean refusedTimestampFormat(int status, String body) {
        return status >= 400 && body != null && body.contains("Timestamp format must be");
    }

    /**
     * Reads a peer's {@code message_timestamp}: RFC 3339 with an offset. The form without a zone that v0.4 sends is still
     * accepted, and read in this node's own zone as v0.4 does.
     */
    public static Timestamp parseMessageTimestamp(String value) {
        if (value == null) throw new IllegalArgumentException("message_timestamp is missing.");
        if (value.indexOf('T') < 0) return Timestamp.valueOf(value);
        try {
            return Timestamp.from(java.time.OffsetDateTime.parse(value).toInstant());
        } catch (java.time.format.DateTimeParseException e) {
            throw new IllegalArgumentException("message_timestamp is not an RFC 3339 date and time.");
        }
    }

    private static String abbreviate(String s) {
        if (s == null) return "";
        s = s.replaceAll("\\s+", " ").trim();
        return s.length() > 300 ? s.substring(0, 300) + "..." : s;
    }

    /** Records the checksum of the governed bytes so a retry knows the file is already governed. */
    private void markGoverned(Connection conn, UUID tid, byte[] governed) throws Exception {
        try (PreparedStatement ps = conn.prepareStatement("UPDATE data_transfers SET file_checksum = ?, file_size_bytes = ? WHERE transfer_id = ?")) {
            ps.setString(1, "GOVERNED:" + hashSha256(new String(governed, StandardCharsets.UTF_8)));
            ps.setLong(2, governed.length);
            ps.setObject(3, tid);
            ps.executeUpdate();
        }
    }

    /**
     * Transport-level failure: put the transfer back to Pending with the contract's backoff, or fail it for good once the
     * contract's number of tries is used up (C6). With no setting on the contract this is five tries over about 43 minutes.
     */
    void retryOrFail(UUID tid, int previousAttempts, String reason, org.tsicoop.dxnode.delivery.RetryPolicy policy) {
        int attempt = previousAttempts + 1;
        if (attempt >= policy.maxAttempts()) {
            failFinal(tid, reason + " (gave up after " + attempt + " attempts)");
            return;
        }
        long delay = policy.delayAfter(attempt);
        Connection conn = null; PreparedStatement pstmt = null; PoolDB pool = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            pstmt = conn.prepareStatement("UPDATE data_transfers SET status = 'Pending', retry_count = ?, " +
                    "next_retry_at = ?, error_message = ? WHERE transfer_id = ?");
            pstmt.setInt(1, attempt);
            pstmt.setTimestamp(2, NodeClock.timestampAfterMillis(delay * 1000L));
            pstmt.setString(3, reason + " - attempt " + attempt + " of " + policy.maxAttempts() + ", retrying in " + delay + "s");
            pstmt.setObject(4, tid);
            pstmt.executeUpdate();
        } catch (Exception e) {
            failFinal(tid, reason);
        } finally {
            try { if (pool != null) pool.cleanup(null, pstmt, conn); } catch (Exception ignored) {}
        }
    }

    /**
     * The one place a transfer is failed for good. It counts this try, stores the reason, and writes a
     * {@code TRANSFER_FAILED} audit event carrying the number of attempts, so a final failure is never silent (SD 6.9).
     * A failed transfer can be sent again with {@link #resend}.
     */
    void failFinal(UUID tid, String reason) {
        PoolDB pool = null; Connection conn = null; PreparedStatement ps = null; ResultSet rs = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            ps = conn.prepareStatement("UPDATE data_transfers SET status = 'Failed', error_message = ?, retry_count = retry_count + 1, " +
                    "next_retry_at = NULL, end_time = ? WHERE transfer_id = ? RETURNING retry_count, contract_id, receiver_node_id, trace_id");
            ps.setString(1, reason);
            ps.setTimestamp(2, NodeClock.timestamp());
            ps.setObject(3, tid);
            rs = ps.executeQuery();
            if (rs.next()) {
                JSONObject d = new JSONObject();
                d.put("transfer_id", tid.toString());
                d.put("contract_id", rs.getString("contract_id"));
                d.put("receiver_node_id", rs.getString("receiver_node_id"));
                d.put("attempts", rs.getInt("retry_count"));
                d.put("trace_id", rs.getString("trace_id"));
                d.put("reason", reason);
                d.put("final", Boolean.TRUE);
                AuditEvents.record("TRANSFER_FAILED", "ERROR", "TRANSFER_ENGINE", "TRANSFER", tid, d);
            }
        } catch (Exception e) {
            System.err.println("[TransferEngine] Could not record the final failure of " + tid + ": " + e.getMessage());
        } finally {
            try { if (pool != null) pool.cleanup(rs, ps, conn); } catch (Exception ignored) {}
        }
    }

    /**
     * Sends a Failed transfer again (C6): back to Pending with a fresh set of tries, same transfer id, so a receiver that
     * already stored it acknowledges the repeat instead of storing it twice. Only an outbound transfer whose staged file
     * is still there can be resent.
     *
     * @param appId the calling application, or null for an administrator; an application must be authorised on the contract
     * @param actor who asked, for the audit trail
     * @throws IllegalArgumentException when there is no such transfer for the caller
     * @throws IllegalStateException    when it is not Failed, is not ours to send, or its staged payload is gone
     */
    public JSONObject resend(UUID tid, UUID appId, String actor) throws Exception {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement ps = null; ResultSet rs = null;
        String reason; UUID contractId;
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement(
                "SELECT t.status, t.retention_status, t.file_name, t.contract_id, t.error_message, " +
                "(t.sender_node_id = (SELECT node_id FROM node_config LIMIT 1)) AS ours, cfg.storage_active_path, " +
                (appId == null ? "TRUE" : "EXISTS (SELECT 1 FROM app_contracts ac WHERE ac.contract_id = t.contract_id AND ac.app_id = ?)") + " AS allowed " +
                "FROM data_transfers t CROSS JOIN (SELECT storage_active_path FROM node_config LIMIT 1) cfg WHERE t.transfer_id = ?");
            int i = 1;
            if (appId != null) ps.setObject(i++, appId);
            ps.setObject(i, tid);
            rs = ps.executeQuery();
            if (!rs.next() || !rs.getBoolean("allowed")) throw new IllegalArgumentException("No such transfer.");
            if (!rs.getBoolean("ours")) throw new IllegalStateException("Only the sending node can resend a transfer.");
            if (!"Failed".equals(rs.getString("status"))) throw new IllegalStateException("Only a Failed transfer can be resent; this one is " + rs.getString("status") + ".");
            if (!"Active".equals(rs.getString("retention_status"))) throw new IllegalStateException("The payload was archived or purged and cannot be resent.");
            if (!Files.exists(PayloadStore.locate(rs.getString("storage_active_path"), tid, rs.getString("file_name")))) {
                throw new IllegalStateException("The staged payload is no longer on this node, so it cannot be resent.");
            }
            reason = rs.getString("error_message");
            contractId = (UUID) rs.getObject("contract_id");
        } finally { pool.cleanup(rs, ps, conn); }

        PoolDB p2 = new PoolDB(); Connection c2 = null; PreparedStatement u = null;
        try {
            c2 = p2.getConnection();
            u = c2.prepareStatement("UPDATE data_transfers SET status = 'Pending', retry_count = 0, next_retry_at = NULL, " +
                    "error_message = NULL, end_time = NULL WHERE transfer_id = ? AND status = 'Failed'");
            u.setObject(1, tid);
            if (u.executeUpdate() == 0) throw new IllegalStateException("The transfer changed state; try again.");
        } finally { p2.cleanup(null, u, c2); }

        JSONObject d = new JSONObject();
        d.put("transfer_id", tid.toString());
        d.put("contract_id", contractId.toString());
        d.put("previous_error", reason);
        AuditEvents.record("TRANSFER_RESENT", "INFO", actor, "TRANSFER", tid, d);
        startTransfer(tid);
        JSONObject out = new JSONObject();
        out.put("success", true);
        out.put("transfer_id", tid.toString());
        out.put("status", "Pending");
        return out;
    }

    /**
     * REPLAY PROTECTION: RECEIVER PHASE
     * Validates an incoming P2P transfer against freshness and sequence monotonicity.
     * Called by DXManager or InterceptingFilter during reception.
     */
    public void verifyIncomingTransfer(String senderNodeId, UUID contractId, long incomingSeq, String timestampStr) throws SecurityException, SQLException {
        // 1. Freshness Check
        Timestamp incomingTs;
        try {
            incomingTs = parseMessageTimestamp(timestampStr);
        } catch (IllegalArgumentException e) {
            throw new SecurityException("Replay Protection: message_timestamp is missing or unreadable.");
        }
        long drift = Math.abs(NodeClock.millis() - incomingTs.getTime());
        if (drift > FRESHNESS_THRESHOLD_MS) {
            throw new SecurityException("Replay Protection: Timestamp drift exceeds 5-minute window. Potential stale replay attack.");
        }

        // 2. Monotonicity Check
        Connection conn = null; PreparedStatement pstmt = null; ResultSet rs = null; PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            String sql = "SELECT MAX(sequence_number) FROM data_transfers WHERE sender_node_id = ? AND contract_id = ?";
            pstmt = conn.prepareStatement(sql);
            pstmt.setString(1, senderNodeId);
            pstmt.setObject(2, contractId);
            rs = pstmt.executeQuery();
            
            long lastSeq = 0;
            if (rs.next()) lastSeq = rs.getLong(1);
            
            if (incomingSeq <= lastSeq) {
                throw new SecurityException("Replay Protection: Incoming sequence (" + incomingSeq + ") is not greater than last received (" + lastSeq + "). Transaction rejected.");
            }
        } finally { pool.cleanup(rs, pstmt, conn); }
    }

    private long getNextOutboundSequence(Connection conn, UUID contractId, String receiverNodeId) throws SQLException {
        String sql = "SELECT COALESCE(MAX(sequence_number), 0) + 1 FROM data_transfers " +
                     "WHERE contract_id = ? AND receiver_node_id = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setObject(1, contractId);
            ps.setString(2, receiverNodeId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getLong(1) : 1;
            }
        }
    }

    private void saveSequenceMetadata(Connection conn, UUID tid, long seq, Timestamp ts) throws SQLException {
        String sql = "UPDATE data_transfers SET sequence_number = ?, message_timestamp = ? WHERE transfer_id = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, seq);
            ps.setTimestamp(2, ts);
            ps.setObject(3, tid);
            ps.executeUpdate();
        }
    }

    // -------------------------------------------------------------------------
    // SCHEMA ADDITIONS (idempotent; db/05_transfer_retry.sql does the same for fresh installs)
    // -------------------------------------------------------------------------

    private volatile boolean schemaReady = false;

    /** Runs once the database pool is usable (the listener starts before the application config is loaded). */
    private synchronized void ensureSchema() {
        if (schemaReady) return;
        Connection conn = null; Statement st = null; PoolDB pool = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            st = conn.createStatement();
            st.execute("ALTER TABLE data_transfers ADD COLUMN IF NOT EXISTS retry_count INT NOT NULL DEFAULT 0");
            st.execute("ALTER TABLE data_transfers ADD COLUMN IF NOT EXISTS next_retry_at TIMESTAMP WITH TIME ZONE NULL");
            schemaReady = true;
        } catch (Exception e) {
            System.err.println("[TransferEngine] Schema check failed: " + e.getMessage());
        } finally {
            try { if (st != null) st.close(); } catch (Exception ignored) {}
            try { if (pool != null) pool.cleanup(null, null, conn); } catch (Exception ignored) {}
        }
    }

    // -------------------------------------------------------------------------
    // MAINTENANCE: retention purge and nonce clean-up
    // -------------------------------------------------------------------------

    /**
     * Deletes payload files of finished transfers whose contract retention period has elapsed and marks
     * the transfer row Purged (the metadata row is kept). Contracts without a retention period are kept.
     * Also removes sync nonces that expired more than 24 hours ago.
     * Safe to run repeatedly; also exposed to administrators as transfers/run_maintenance.
     */
    public synchronized JSONObject runMaintenance() throws Exception {
        ensureSchema();
        int purged = 0, missing = 0, nonces = 0;
        Connection conn = null; PreparedStatement ps = null; ResultSet rs = null; PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            String activePath = null;
            ps = conn.prepareStatement("SELECT storage_active_path FROM node_config LIMIT 1");
            rs = ps.executeQuery();
            if (rs.next()) activePath = rs.getString(1);
            rs.close(); ps.close();

            if (activePath != null) {
                ps = conn.prepareStatement(
                    "SELECT t.transfer_id, t.file_name FROM data_transfers t " +
                    "JOIN data_contracts c ON c.contract_id = t.contract_id " +
                    "WHERE t.retention_status = 'Active' AND t.status IN ('Delivered','Received','Failed') " +
                    "AND t.end_time IS NOT NULL AND c.retention_policy_days IS NOT NULL " +
                    "AND t.end_time < NOW() - (c.retention_policy_days * INTERVAL '1 day') LIMIT 500");
                rs = ps.executeQuery();
                List<Object[]> due = new ArrayList<>();
                while (rs.next()) due.add(new Object[]{rs.getObject(1), rs.getString(2)});
                rs.close(); ps.close();

                for (Object[] d : due) {
                    try {
                        Path f = PayloadStore.locate(activePath, (UUID) d[0], (String) d[1]);
                        if (Files.deleteIfExists(f)) purged++; else missing++;
                    } catch (Exception e) {
                        System.err.println("[TransferEngine] Could not purge " + d[1] + ": " + e.getMessage());
                        continue;
                    }
                    try (PreparedStatement up = conn.prepareStatement(
                            "UPDATE data_transfers SET retention_status = 'Purged', purged_at = NOW() WHERE transfer_id = ?")) {
                        up.setObject(1, d[0]);
                        up.executeUpdate();
                    }
                }
            }

            ps = conn.prepareStatement("DELETE FROM sync_nonces WHERE expires_at < NOW() - INTERVAL '24 hours'");
            nonces = ps.executeUpdate();
        } finally { pool.cleanup(rs, ps, conn); }

        JSONObject out = new JSONObject();
        out.put("success", true);
        out.put("payloads_purged", purged);
        out.put("payloads_already_missing", missing);
        out.put("nonces_removed", nonces);
        return out;
    }

    // -------------------------------------------------------------------------
    // RECEIVER-SIDE CONTRACT ENFORCEMENT
    // -------------------------------------------------------------------------

    /**
     * The receiver is the authority on its own contract, so it does not trust that a sender governed
     * the data. Checks an inbound payload against the receiver's copy of the contract:
     *   L1  structure against the schema (anonymised fields are exempt from value rules, because the
     *       sender has already replaced them with a mask, hash or token), and
     *   L2  every field the contract says must be anonymised actually is, in the declared form.
     * The payload is NOT transformed again, so hashing is never applied twice.
     *
     * @throws IllegalArgumentException with a "Contract Violation" message when the payload fails.
     */
    public void validateInbound(byte[] data, String format, JSONObject schema, JSONObject metadata) throws Exception {
        org.tsicoop.dxnode.envelope.ProtocolChecks.check(data, format, metadata);   // envelope or data-leg shape first
        JSONObject anonRules = anonymisationRules(metadata);
        if ("csv".equals(format)) {
            validateInboundCsv(data, schema, anonRules);
            return;
        }
        String jsonStr = new String(data, StandardCharsets.UTF_8);
        JsonNode payloadNode = mapper.readTree(jsonStr);

        JSONObject relaxed = (JSONObject) new JSONParser().parse(schema.toJSONString());
        boolean dataLeg = isDataLeg(new JSONParser().parse(jsonStr));
        // In a data-leg message the business fields, and so the anonymisation rules, are inside "payload".
        Object props = dataLeg ? nestedProperties(relaxed) : relaxed.get("properties");
        if (props instanceof JSONObject && anonRules != null) {
            for (Object field : anonRules.keySet()) {
                if (((JSONObject) props).containsKey(field)) ((JSONObject) props).put(field, new JSONObject());
            }
        }
        JsonSchema jsonSchema = JsonSchemaFactory.getInstance(SpecVersion.VersionFlag.V7).getSchema(relaxed.toJSONString());
        Set<ValidationMessage> assertions = jsonSchema.validate(payloadNode);
        if (!assertions.isEmpty()) {
            StringBuilder log = new StringBuilder("Contract Violation: ");
            for (ValidationMessage m : assertions) log.append("[").append(m.getMessage()).append("] ");
            throw new IllegalArgumentException(log.toString());
        }

        JSONObject payload = (JSONObject) new JSONParser().parse(jsonStr);
        if (dataLeg) payload = (JSONObject) payload.get("payload");
        if (anonRules != null) {
            for (Object key : anonRules.keySet()) {
                String field = (String) key;
                if (payload.containsKey(field)) requireAnonymised(field, payload.get(field), anonRules.get(field));
            }
        }
    }

    /**
     * L1 on a sync reply (C7): checks it against the response schema the contract declares in
     * {@code metadata.response_schema}. A contract that declares none is not checked. The reply is only read, never
     * changed, so a signed artefact inside it passes through exactly as it arrived.
     *
     * @param relaxAnonymised true on the caller, whose reply has already been through the receiver's L2: a field the
     *                        contract anonymises may then no longer match its original type, so its rules are lifted
     * @throws InvalidReplyException when the reply does not match the schema
     */
    public void validateResponse(JSONObject response, JSONObject metadata, boolean relaxAnonymised) throws InvalidReplyException {
        validateResponse(response, metadata, relaxAnonymised, null);
    }

    /**
     * As above, for a reply on a profile (system) contract the check has two steps, as for requests: the reply must be a
     * valid envelope tied to its request by {@code correlation_id}, then the whole reply must match the contract's
     * {@code response_schema}, which describes the full envelope and constrains its body. A data contract's reply is
     * not enveloped and gets the second step only.
     *
     * @param requestCorrelationId the request's correlation_id, or null
     */
    public void validateResponse(JSONObject response, JSONObject metadata, boolean relaxAnonymised, String requestCorrelationId) throws InvalidReplyException {
        try {
            org.tsicoop.dxnode.envelope.ProtocolChecks.checkReply(response, metadata, requestCorrelationId);
        } catch (org.tsicoop.dxnode.envelope.EnvelopeException e) {
            throw new InvalidReplyException("the reply is not a valid envelope: " + e.getMessage());
        }
        Object declared = metadata == null ? null : metadata.get("response_schema");
        if (!(declared instanceof JSONObject)) return;
        try {
            JSONObject schema = (JSONObject) new JSONParser().parse(((JSONObject) declared).toJSONString());
            if (relaxAnonymised) {
                JSONObject anon = anonymisationRules(metadata);
                Object props = schema.get("properties");
                if (props instanceof JSONObject && anon != null) {
                    for (Object field : anon.keySet()) if (((JSONObject) props).containsKey(field)) ((JSONObject) props).put(field, new JSONObject());
                }
            }
            JsonSchema jsonSchema = JsonSchemaFactory.getInstance(SpecVersion.VersionFlag.V7).getSchema(schema.toJSONString());
            Set<ValidationMessage> problems = jsonSchema.validate(mapper.readTree(response == null ? "{}" : response.toJSONString()));
            if (!problems.isEmpty()) {
                StringBuilder sb = new StringBuilder("the reply does not match the contract's response schema: ");
                for (ValidationMessage m : problems) sb.append("[").append(m.getMessage()).append("] ");
                throw new InvalidReplyException(sb.toString().trim());
            }
        } catch (InvalidReplyException e) {
            throw e;
        } catch (Exception e) {
            throw new InvalidReplyException("the contract's response schema could not be applied: " + e.getMessage());
        }
    }

    /** A data-leg message carries dpdp_ref and the business fields under "payload" (see envelope.DataLeg). */
    private static boolean isDataLeg(Object parsed) {
        return parsed instanceof JSONObject && ((JSONObject) parsed).containsKey("dpdp_ref") && ((JSONObject) parsed).get("payload") instanceof JSONObject;
    }

    /** The "properties" object of the schema for the "payload" field, or null when the schema does not describe it. */
    private static Object nestedProperties(JSONObject schema) {
        Object top = schema.get("properties");
        if (!(top instanceof JSONObject)) return null;
        Object payloadSchema = ((JSONObject) top).get("payload");
        return payloadSchema instanceof JSONObject ? ((JSONObject) payloadSchema).get("properties") : null;
    }

    private void validateInboundCsv(byte[] data, JSONObject schema, JSONObject anonRules) {
        List<String> lines = Arrays.asList(new String(data, StandardCharsets.UTF_8).split("\\r?\\n"));
        if (lines.isEmpty() || lines.get(0).isBlank()) throw new IllegalArgumentException("Contract Violation: empty CSV payload.");
        String[] headers = lines.get(0).split(",");
        JSONArray fields = (JSONArray) schema.get("fields");
        List<String> expected = new ArrayList<>();
        if (fields != null) for (Object f : fields) expected.add(((JSONObject) f).get("name").toString());
        if (!Arrays.asList(headers).equals(expected)) {
            throw new IllegalArgumentException("Contract Violation: CSV header does not match the contract fields.");
        }
        if (anonRules == null) return;
        for (int i = 1; i < lines.size(); i++) {
            if (lines.get(i).isBlank()) continue;
            String[] values = lines.get(i).split(",");
            for (int j = 0; j < headers.length && j < values.length; j++) {
                Object rule = anonRules.get(headers[j]);
                if (rule != null) requireAnonymised(headers[j], values[j], rule);
            }
        }
    }

    private static JSONObject anonymisationRules(JSONObject metadata) {
        Object gr = metadata.get("governance_rules");
        if (!(gr instanceof JSONObject)) return null;
        Object ar = ((JSONObject) gr).get("pii_anonymization");
        return ar instanceof JSONObject ? (JSONObject) ar : null;
    }

    private static void requireAnonymised(String field, Object value, Object rule) {
        if (value == null) return;
        String v = value.toString();
        if (v.isEmpty()) return;
        String r = String.valueOf(rule).toUpperCase();
        boolean ok;
        switch (r) {
            case "MASK":     ok = v.matches("^\\*{4}.{0,4}$"); break;
            case "HASH":     ok = v.matches("^[0-9a-f]{64}$"); break;
            case "TOKENIZE": ok = v.matches("^\\[TOKEN:[0-9a-fA-F-]{36}\\]$"); break;
            default:         return;   // NONE or unknown: nothing to enforce
        }
        if (!ok) throw new IllegalArgumentException(
            "Contract Violation: field '" + field + "' must be anonymised (" + r + ") before it is sent.");
    }

    /** Same L2 conformance check for a response coming back from a partner (never re-applies the transform). */
    public void requireAnonymisedFields(JSONObject payload, JSONObject metadata) {
        JSONObject anonRules = anonymisationRules(metadata);
        if (anonRules == null) return;
        for (Object key : anonRules.keySet()) {
            String field = (String) key;
            if (payload.containsKey(field)) requireAnonymised(field, payload.get(field), anonRules.get(field));
        }
    }

    public byte[] applyGovernance(byte[] data, String format, JSONObject schema, JSONObject metadata) throws Exception {
        org.tsicoop.dxnode.envelope.ProtocolChecks.check(data, format, metadata);   // never send a message the receiver must refuse
        if ("csv".equals(format)) return processCsvGovernance(data, schema, metadata);
        return processJsonGovernance(data, schema, metadata);
    }

    /**
     * Applies only L2 PII anonymization to a JSON payload, skipping L1 schema validation.
     * Used for sync response payloads, which have a different structure than the request schema.
     */
    public byte[] applyPiiOnly(byte[] data, JSONObject metadata) throws Exception {
        String jsonStr = new String(data, StandardCharsets.UTF_8);
        JSONObject payload = (JSONObject) new JSONParser().parse(jsonStr);
        JSONObject governanceRules = (JSONObject) metadata.get("governance_rules");
        JSONObject anonRules = governanceRules != null ? (JSONObject) governanceRules.get("pii_anonymization") : null;
        if (anonRules != null) {
            for (Object key : anonRules.keySet()) {
                String fieldName = (String) key;
                if (payload.containsKey(fieldName)) payload.put(fieldName, transformValue(payload.get(fieldName), anonRules.get(fieldName).toString()));
            }
        }
        return payload.toJSONString().getBytes(StandardCharsets.UTF_8);
    }

    private byte[] processJsonGovernance(byte[] data, JSONObject schema, JSONObject metadata) throws Exception {
        String jsonStr = new String(data, StandardCharsets.UTF_8);
        JsonNode payloadNode = mapper.readTree(jsonStr);
        JsonSchemaFactory factory = JsonSchemaFactory.getInstance(SpecVersion.VersionFlag.V7);
        JsonSchema jsonSchema = factory.getSchema(schema.toJSONString());
        
        Set<ValidationMessage> assertions = jsonSchema.validate(payloadNode);
        if (!assertions.isEmpty()) {
            StringBuilder errorLog = new StringBuilder("Contract Violation: ");
            for (ValidationMessage msg : assertions) errorLog.append("[").append(msg.getMessage()).append("] ");
            throw new IllegalArgumentException(errorLog.toString());
        }

        JSONObject payload = (JSONObject) new JSONParser().parse(jsonStr);
        JSONObject governanceRules = (JSONObject) metadata.get("governance_rules");
        JSONObject anonRules = governanceRules != null ? (JSONObject) governanceRules.get("pii_anonymization") : null;
        // In a data-leg message the rules apply to the business fields inside "payload", not to dpdp_ref.
        JSONObject target = isDataLeg(payload) ? (JSONObject) payload.get("payload") : payload;

        if (anonRules != null) {
            for (Object key : anonRules.keySet()) {
                String fieldName = (String) key;
                if (target.containsKey(fieldName)) target.put(fieldName, transformValue(target.get(fieldName), anonRules.get(fieldName).toString()));
            }
        }
        return payload.toJSONString().getBytes(StandardCharsets.UTF_8);
    }

    private byte[] processCsvGovernance(byte[] data, JSONObject schema, JSONObject metadata) throws Exception {
        String csvStr = new String(data, StandardCharsets.UTF_8);
        List<String> lines = Arrays.asList(csvStr.split("\\r?\\n"));
        if (lines.isEmpty()) throw new IllegalArgumentException("Empty CSV payload.");

        String[] headers = lines.get(0).split(",");
        JSONArray fields = (JSONArray) schema.get("fields");
        List<String> expectedHeaders = (List<String>) fields.stream().map(f -> ((JSONObject)f).get("name").toString()).collect(Collectors.toList());

        if (headers.length != expectedHeaders.size()) throw new IllegalArgumentException("CSV Header mismatch.");

        JSONObject governanceRules = (JSONObject) metadata.get("governance_rules");
        JSONObject anonRules = governanceRules != null ? (JSONObject) governanceRules.get("pii_anonymization") : null;
        StringBuilder processedCsv = new StringBuilder(lines.get(0)).append("\n");

        for (int i = 1; i < lines.size(); i++) {
            String[] values = lines.get(i).split(",");
            String[] processedValues = new String[headers.length];
            for (int j = 0; j < headers.length; j++) {
                String val = (j < values.length) ? values[j] : "";
                String rule = anonRules != null ? (String) anonRules.get(headers[j]) : "NONE";
                processedValues[j] = (rule != null && !"NONE".equals(rule)) ? transformValue(val, rule) : val;
            }
            processedCsv.append(String.join(",", processedValues)).append("\n");
        }
        return processedCsv.toString().getBytes(StandardCharsets.UTF_8);
    }

    private String transformValue(Object value, String method) {
        if (value == null) return "";
        String valStr = value.toString();
        switch (method.toUpperCase()) {
            case "MASK": return valStr.length() > 4 ? "****" + valStr.substring(valStr.length() - 4) : "****";
            case "HASH": return hashSha256(valStr);
            case "TOKENIZE": return "[TOKEN:" + UUID.nameUUIDFromBytes(valStr.getBytes(StandardCharsets.UTF_8)) + "]";
            default: return valStr;
        }
    }

    private String hashSha256(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder hexString = new StringBuilder();
            for (byte b : hash) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) hexString.append('0');
                hexString.append(hex);
            }
            return hexString.toString();
        } catch (Exception e) { return "HASH_ERROR"; }
    }

    private void updateStatus(UUID tid, String status, String error) {
        Connection conn = null; PreparedStatement pstmt = null; PoolDB pool = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            String sql = "UPDATE data_transfers SET status = ?, error_message = ?, " +
                         "end_time = CASE WHEN ? IN ('Delivered', 'Failed') THEN NOW() ELSE end_time END " +
                         "WHERE transfer_id = ?";
            pstmt = conn.prepareStatement(sql);
            pstmt.setString(1, status);
            pstmt.setString(2, error);
            pstmt.setString(3, status);
            pstmt.setObject(4, tid);
            pstmt.executeUpdate();
        } catch (Exception e) {
            System.err.println("[TransferEngine] Status Update Error: " + e.getMessage());
        } finally {
            try { if (pool != null) pool.cleanup(null, pstmt, conn); } catch (Exception ignored) {}
        }
    }

    @Override public void contextDestroyed(ServletContextEvent sce) {
        if (scheduler != null) scheduler.shutdownNow();
        if (transferPool != null) transferPool.shutdownNow();
    }
}