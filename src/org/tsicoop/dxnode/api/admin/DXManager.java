package org.tsicoop.dxnode.api.admin;

import org.tsicoop.dxnode.framework.*;
import org.tsicoop.dxnode.framework.SyncEngine;
import org.json.simple.parser.JSONParser;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.*;
import java.util.Base64;
import java.util.UUID;

/**
 * Service to manage and monitor data transfers.
 * Standardized on JSON-based exchanges (Base64 encoded payloads).
 * REVISED: Implements Receiver-side Replay Protection and cryptographic sequence persistence.
 * Instrumented with forensic audit logging.
 */
public class DXManager implements Action {

    @Override
    public void post(HttpServletRequest req, HttpServletResponse res) {
        try {
            JSONObject input = InputProcessor.getInput(req); 
            
            String func = req.getHeader("X-DX-FUNCTION");
            if (func == null || func.isEmpty()) {
                func = (input != null) ? (String) input.get("_func") : null;
            }

            if (func == null) {
                OutputProcessor.errorResponse(res, 400, "Bad Request", "Function identifier missing.", req.getRequestURI());
                return;
            }

            switch (func.toLowerCase()) {
                case "list_transfers":
                    OutputProcessor.send(res, 200, listTransfersFromDb(input));
                    break;

                case "list_breakers":
                    OutputProcessor.send(res, 200, listBreakers());
                    break;

                case "reset_breaker": {
                    // C8: close one (partner, service) breaker by hand
                    SyncEngine.getInstance().breaker().reset((String) input.get("partner_node_id"), (String) input.get("contract_id"));
                    JSONObject done = new JSONObject();
                    done.put("success", true);
                    OutputProcessor.send(res, 200, done);
                    break;
                }

                case "resend_transfer": {
                    // C6: send a Failed transfer again (same transfer id, a fresh set of tries)
                    UUID resendId = UUID.fromString((String) input.get("transfer_id"));
                    OutputProcessor.send(res, 200, TransferEngine.getInstance().resend(resendId, null, resolveActor(req)));
                    break;
                }

                case "list_arrivals":
                    OutputProcessor.send(res, 200, listArrivals(input));
                    break;

                case "initiate_transfer":
                    JSONObject initResult = handleOutboundInitiation(input, req);
                    TransferEngine.getInstance().startTransfer(UUID.fromString((String) initResult.get("transfer_id")));
                    OutputProcessor.send(res, 201, initResult);
                    break;

                case "receive_transfer_stream":
                    handleIncomingJsonTransfer(input, res, req);
                    break;

                case "receive_sync_request":
                    SyncEngine.getInstance().receiveSyncRequest(input, res, req);
                    break;

                case "execute_sync_request":
                    OutputProcessor.send(res, 200, executeSyncRequestAdmin(input));
                    break;

                case "list_sync_audit_logs":
                    OutputProcessor.send(res, 200, listSyncAuditLogs(input));
                    break;

                case "run_maintenance":
                    OutputProcessor.send(res, 200, TransferEngine.getInstance().runMaintenance());
                    break;

                case "get_transfer_payload":
                    OutputProcessor.send(res, 200, getTransferPayload(input, req));
                    break;

                default:
                    OutputProcessor.errorResponse(res, 400, "Bad Request", "Unknown Function: " + func, req.getRequestURI());
            }
        } catch (IllegalArgumentException e) {
            OutputProcessor.errorResponse(res, 400, "Validation Error", e.getMessage(), req.getRequestURI());
        } catch (org.tsicoop.dxnode.delivery.DeadlineExceededException e) {
            OutputProcessor.errorResponse(res, 504, "Gateway Timeout", e.getMessage(), req.getRequestURI());
        } catch (org.tsicoop.dxnode.delivery.CircuitBreaker.OpenException e) {
            OutputProcessor.errorResponse(res, 503, "Service Unavailable", e.getMessage(), req.getRequestURI());
        } catch (IllegalStateException e) {
            OutputProcessor.errorResponse(res, 409, "Conflict", e.getMessage(), req.getRequestURI());
        } catch (Exception e) {
            e.printStackTrace();
            OutputProcessor.errorResponse(res, 500, "Internal Protocol Error", e.getMessage(), req.getRequestURI());
        }
    }

    private JSONObject getTransferPayload(JSONObject input, HttpServletRequest req) throws Exception {
        String tid = (String) input.get("transfer_id");
        if (tid == null) throw new IllegalArgumentException("transfer_id required.");

        Connection conn = null; PreparedStatement pstmt = null; ResultSet rs = null; PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            String activePath = "";
            pstmt = conn.prepareStatement("SELECT storage_active_path FROM node_config LIMIT 1");
            rs = pstmt.executeQuery();
            if (rs.next()) activePath = rs.getString(1);
            rs.close(); pstmt.close();

            pstmt = conn.prepareStatement("SELECT file_name FROM data_transfers WHERE transfer_id = ?");
            pstmt.setObject(1, UUID.fromString(tid));
            rs = pstmt.executeQuery();
            
            if (rs.next()) {
                String fileName = rs.getString("file_name");
                Path filePath = PayloadStore.locate(activePath, UUID.fromString(tid), fileName);
                
                if (Files.exists(filePath)) {
                    String content = Files.readString(filePath, StandardCharsets.UTF_8);
                    
                    JSONObject details = new JSONObject();
                    details.put("file_name", fileName);
                    details.put("action", "UI_INSPECTION");
                    logAudit("DATA_ACCESS", "INFO", resolveActor(req), tid, details, req);

                    JSONObject out = new JSONObject();
                    out.put("success", true);
                    out.put("payload", content);
                    return out;
                }
            }
            return new JSONObject() {{ put("success", false); put("message", "File content purged."); }};
        } finally { pool.cleanup(rs, pstmt, conn); }
    }

    private JSONObject handleOutboundInitiation(JSONObject input, HttpServletRequest req) throws Exception {
        Connection conn = null; PreparedStatement pstmt = null; ResultSet rs = null; PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            String localNodeId = ""; String activePath = "";
            pstmt = conn.prepareStatement("SELECT node_id, storage_active_path FROM node_config LIMIT 1");
            rs = pstmt.executeQuery();
            if (rs.next()) {
                localNodeId = rs.getString("node_id");
                activePath = rs.getString("storage_active_path");
            }
            pstmt.close();

            String contractId = (String) input.get("contract_id");
            String fileName = (String) input.get("file_name");
            String fileDataBase64 = (String) input.get("file_data");
            SafeFilePath.requireSafeName(fileName);

            // Derive receiver from contract (not from UI input)
            String receiverNodeId;
            pstmt = conn.prepareStatement(
                "SELECT c.receiver_node_id FROM data_contracts c " +
                "JOIN contract_participants cp ON cp.contract_id = c.contract_id " +
                "WHERE c.contract_id = ? AND cp.node_id = ? AND cp.status = 'Active' AND c.status = 'Active' " +
                "AND c.interaction_type = 'async'");
            pstmt.setObject(1, UUID.fromString(contractId));
            pstmt.setString(2, localNodeId);
            rs = pstmt.executeQuery();
            if (!rs.next()) throw new IllegalArgumentException(
                "Contract not found, not an async contract, or local node is not an active participant.");
            receiverNodeId = rs.getString("receiver_node_id");
            pstmt.close();

            byte[] fileBytes = Base64.getDecoder().decode(fileDataBase64);
            UUID tid = UUID.randomUUID();
            Files.write(PayloadStore.create(activePath, tid, fileName), fileBytes);

            String sql = "INSERT INTO data_transfers (transfer_id, contract_id, sender_node_id, receiver_node_id, " +
                         "file_name, file_size_bytes, file_checksum, sequence_number, message_timestamp, status, start_time, trace_id) " +
                         "VALUES (?, ?, ?, ?, ?, ?, 'UPLOAD_STAGED', 0, NOW(), 'Pending', NOW(), ?)";
            
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, tid);
            pstmt.setObject(2, UUID.fromString(contractId));
            pstmt.setString(3, localNodeId);
            pstmt.setString(4, receiverNodeId);
            pstmt.setString(5, fileName);
            pstmt.setLong(6, (long) fileBytes.length);
            pstmt.setString(7, org.tsicoop.dxnode.delivery.Trace.orNew(input.get("trace_id")));   // C9: the caller's, or a new one
            pstmt.executeUpdate();

            JSONObject details = new JSONObject();
            details.put("receiver", receiverNodeId);
            details.put("file", fileName);
            logAudit("TRANSFER", "INFO", resolveActor(req), tid.toString(), details, req);

            return new JSONObject() {{ put("success", true); put("transfer_id", tid.toString()); }};
        } finally { pool.cleanup(rs, pstmt, conn); }
    }

    /** True when the id belongs to a transfer that is not this sender's on this contract. */
    static boolean transferIdTaken(UUID transferId, String senderNodeId, UUID contractId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement ps = null; ResultSet rs = null;
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement("SELECT 1 FROM data_transfers WHERE transfer_id = ? " +
                    "AND (sender_node_id IS DISTINCT FROM ? OR contract_id IS DISTINCT FROM ?)");
            ps.setObject(1, transferId);
            ps.setString(2, senderNodeId);
            ps.setObject(3, contractId);
            rs = ps.executeQuery();
            return rs.next();
        } finally { pool.cleanup(rs, ps, conn); }
    }

    /**
     * Handles inbound JSON transfer streams.
     * Integrates P2P Replay Protection by verifying the sequence number and timestamp
     * before persisting the payload.
     */
    private void handleIncomingJsonTransfer(JSONObject input, HttpServletResponse res, HttpServletRequest req) throws Exception {
        String transferId = (String) input.get("transfer_id");
        String contractId = (String) input.get("contract_id");
        String senderNodeId = (String) input.get("sender_node_id");
        String fileName = (String) input.get("file_name");
        String fileDataBase64 = (String) input.get("file_data");
        String messageTimestamp = (String) input.get("message_timestamp");
        // C9: the sender's trace id, from the node's own body. Every node records the same id.
        final String inboundTrace;
        try {
            inboundTrace = org.tsicoop.dxnode.delivery.Trace.normalize(input.get("trace_id"));
        } catch (IllegalArgumentException bad) {
            OutputProcessor.errorResponse(res, 400, "Bad Request", bad.getMessage(), req.getRequestURI());
            return;
        }

        // Reject unsafe names before any state (sequence numbers, registry) is touched.
        SafeFilePath.requireSafeName(fileName);
        
        // 1. Extract and Verify Protocol Metadata for Replay Protection
        long sequenceNumber = 0;
        if (input.get("sequence_number") != null) {
            sequenceNumber = (long) input.get("sequence_number");
        }

        // Participant authorisation check
        {
            Connection authConn = null; PreparedStatement authPs = null; ResultSet authRs = null;
            PoolDB authPool = new PoolDB();
            try {
                authConn = authPool.getConnection();
                authPs = authConn.prepareStatement(
                    "SELECT 1 FROM contract_participants " +
                    "WHERE contract_id = ? AND node_id = ? AND status = 'Active'");
                authPs.setObject(1, UUID.fromString(contractId));
                authPs.setString(2, senderNodeId);
                authRs = authPs.executeQuery();
                if (!authRs.next()) {
                    JSONObject details = new JSONObject();
                    details.put("sender", senderNodeId);
                    details.put("contract_id", contractId);
                    logAudit("SECURITY_UNAUTHORIZED_TRANSFER", "CRITICAL", senderNodeId, transferId, details, req);
                    OutputProcessor.errorResponse(res, 403, "Forbidden",
                        "Sender is not an authorised participant of this contract.", req.getRequestURI());
                    return;
                }
            } finally { authPool.cleanup(authRs, authPs, authConn); }
        }

        // A retry of a transfer we already hold (the sender missed our answer) is acknowledged, not re-processed.
        {
            Connection dupConn = null; PreparedStatement dupPs = null; ResultSet dupRs = null; PoolDB dupPool = new PoolDB();
            try {
                dupConn = dupPool.getConnection();
                dupPs = dupConn.prepareStatement(
                    "SELECT file_name, file_size_bytes FROM data_transfers WHERE transfer_id = ? AND sender_node_id = ? AND contract_id = ? AND status = 'Received'");
                dupPs.setObject(1, UUID.fromString(transferId));
                dupPs.setString(2, senderNodeId);
                dupPs.setObject(3, UUID.fromString(contractId));
                dupRs = dupPs.executeQuery();
                if (dupRs.next()) {
                    // Record the arrival again (idempotent): if the first attempt stored the transfer but failed before
                    // recording it, the sender's retry repairs that here and the application is not left unaware.
                    org.tsicoop.dxnode.inbound.Arrivals.record(UUID.fromString(transferId), UUID.fromString(contractId), senderNodeId, dupRs.getString(1), dupRs.getLong(2), inboundTrace);
                    OutputProcessor.send(res, 200, new JSONObject() {{ put("success", true); put("duplicate", true); }});
                    return;
                }
            } finally { dupPool.cleanup(dupRs, dupPs, dupConn); }
        }

        // The transfer id names where the payload is stored, so an id this node already holds for another sender or
        // contract (including one of its own outbound transfers) is refused.
        if (transferIdTaken(UUID.fromString(transferId), senderNodeId, UUID.fromString(contractId))) {
            JSONObject details = new JSONObject();
            details.put("sender", senderNodeId);
            details.put("contract_id", contractId);
            logAudit("SECURITY_TRANSFER_ID_REUSED", "CRITICAL", senderNodeId, transferId, details, req);
            OutputProcessor.errorResponse(res, 409, "Conflict", "transfer_id is already in use.", req.getRequestURI());
            return;
        }

        try {
            // Perform freshness and monotonicity checks
            TransferEngine.getInstance().verifyIncomingTransfer(
                senderNodeId,
                UUID.fromString(contractId),
                sequenceNumber,
                messageTimestamp
            );
        } catch (SecurityException se) {
            // AUDIT: Record blocked replay attempt
            JSONObject details = new JSONObject();
            details.put("error", se.getMessage());
            details.put("rejected_sequence", sequenceNumber);
            details.put("rejected_timestamp", messageTimestamp);
            logAudit("SECURITY_REPLAY_BLOCKED", "CRITICAL", senderNodeId, transferId, details, req);
            
            OutputProcessor.errorResponse(res, 403, "Forbidden", "Protocol Violation: " + se.getMessage(), req.getRequestURI());
            return;
        }

        Connection conn = null; PreparedStatement pstmt = null; ResultSet rs = null; PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            String activePath = ""; String localNodeId = "";
            pstmt = conn.prepareStatement("SELECT node_id, storage_active_path FROM node_config LIMIT 1");
            rs = pstmt.executeQuery();
            if (rs.next()) {
                localNodeId = rs.getString("node_id");
                activePath = rs.getString("storage_active_path");
            }
            pstmt.close();

            // 2. The receiver is the authority on its contract: it must be the contract's receiver, the
            //    contract must be an Active async one, and the payload must satisfy L1 and L2 as received.
            byte[] data;
            try {
                data = Base64.getDecoder().decode(fileDataBase64);
            } catch (IllegalArgumentException be) {
                OutputProcessor.errorResponse(res, 400, "Bad Request", "file_data is not valid Base64.", req.getRequestURI());
                return;
            }
            pstmt = conn.prepareStatement(
                "SELECT receiver_node_id, status, interaction_type, schema_definition, metadata " +
                "FROM data_contracts WHERE contract_id = ?");
            pstmt.setObject(1, UUID.fromString(contractId));
            rs = pstmt.executeQuery();
            if (!rs.next() || !localNodeId.equals(rs.getString("receiver_node_id"))
                    || !"Active".equalsIgnoreCase(rs.getString("status"))
                    || !"async".equalsIgnoreCase(rs.getString("interaction_type"))) {
                OutputProcessor.errorResponse(res, 403, "Forbidden",
                    "Contract is not an Active async contract received by this node.", req.getRequestURI());
                return;
            }
            JSONObject contractSchema = (JSONObject) new org.json.simple.parser.JSONParser().parse(rs.getString("schema_definition"));
            JSONObject contractMeta = (JSONObject) new org.json.simple.parser.JSONParser().parse(rs.getString("metadata"));
            rs.close(); pstmt.close();
            String contractFormat = contractMeta.get("format") != null ? contractMeta.get("format").toString().toLowerCase() : "json";
            try {
                TransferEngine.getInstance().validateInbound(data, contractFormat, contractSchema, contractMeta);
            } catch (IllegalArgumentException violation) {
                JSONObject details = new JSONObject();
                details.put("sender", senderNodeId);
                details.put("file", fileName);
                details.put("error", violation.getMessage());
                logAudit("SECURITY_CONTRACT_VIOLATION", "WARN", senderNodeId, transferId, details, req);
                OutputProcessor.errorResponse(res, 400, "Contract Violation", violation.getMessage(), req.getRequestURI());
                return;
            }

            // 3. Persist Payload
            Files.write(PayloadStore.create(activePath, UUID.fromString(transferId), fileName), data);

            // 4. Update Registry with validated sequence and timestamp
            String sql = "INSERT INTO data_transfers (transfer_id, contract_id, sender_node_id, receiver_node_id, " +
                         "file_name, file_size_bytes, file_checksum, sequence_number, message_timestamp, status, start_time, end_time, trace_id) " +
                         "VALUES (?, ?, ?, ?, ?, ?, 'RECEPTION_VERIFIED', ?, ?, 'Received', NOW(), NOW(), ?) " +
                         "ON CONFLICT (transfer_id) DO UPDATE SET status = 'Received', end_time = NOW()";
            
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, UUID.fromString(transferId));
            pstmt.setObject(2, UUID.fromString(contractId));
            pstmt.setString(3, senderNodeId);
            pstmt.setString(4, localNodeId);
            pstmt.setString(5, fileName);
            pstmt.setLong(6, (long) data.length);
            pstmt.setLong(7, sequenceNumber);
            pstmt.setTimestamp(8, messageTimestamp != null ? Timestamp.valueOf(messageTimestamp) : new Timestamp(System.currentTimeMillis()));
            pstmt.setString(9, inboundTrace);
            pstmt.executeUpdate();

            // Make the arrival available to the applications authorised on this contract (Client API collect, webhook).
            org.tsicoop.dxnode.inbound.Arrivals.record(UUID.fromString(transferId), UUID.fromString(contractId), senderNodeId, fileName, (long) data.length, inboundTrace);

            JSONObject details = new JSONObject();
            details.put("sender", senderNodeId);
            details.put("file", fileName);
            details.put("sequence", sequenceNumber);
            logAudit("TRANSFER", "INFO", "P2P_PROTOCOL", transferId, details, req);

            OutputProcessor.send(res, 200, new JSONObject() {{ put("success", true); }});
        } finally { pool.cleanup(rs, pstmt, conn); }
    }

    /**
     * The sync circuit breakers that have seen a failure: one per (partner node, service), with the service's contract
     * name, its state, the failures in a row, and when the next trial call is allowed. State is in memory, per process.
     */
    private JSONArray listBreakers() throws SQLException {
        JSONArray arr = new JSONArray();
        java.util.Map<String, String> names = new java.util.HashMap<>();
        Connection conn = null; PreparedStatement ps = null; ResultSet rs = null; PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement("SELECT contract_id::text, name FROM data_contracts");
            rs = ps.executeQuery();
            while (rs.next()) names.put(rs.getString(1), rs.getString(2));
        } finally { pool.cleanup(rs, ps, conn); }
        for (org.tsicoop.dxnode.delivery.CircuitBreaker.Snapshot b : SyncEngine.getInstance().breaker().snapshot()) {
            JSONObject o = new JSONObject();
            o.put("partner_node_id", b.partner);
            o.put("contract_id", b.service);
            o.put("service", names.getOrDefault(b.service, b.service));
            o.put("state", b.state.name());
            o.put("consecutive_failures", b.consecutiveFailures);
            o.put("opened_at", b.openedAtMillis == 0 ? null : java.time.Instant.ofEpochMilli(b.openedAtMillis).toString());
            o.put("retry_at", b.retryAtMillis == 0 ? null : java.time.Instant.ofEpochMilli(b.retryAtMillis).toString());
            arr.add(o);
        }
        return arr;
    }

    /**
     * What is waiting for each application to collect, and the state of its webhook. Read-only; the application
     * collects and acknowledges through the Client API. {@code pending_only} (default true) hides acknowledged arrivals.
     */
    private JSONArray listArrivals(JSONObject input) throws SQLException {
        boolean pendingOnly = !(input != null && Boolean.FALSE.equals(input.get("pending_only")));
        int limit = input != null && input.get("limit") instanceof Number ? Math.max(1, Math.min(500, ((Number) input.get("limit")).intValue())) : 200;
        JSONArray arr = new JSONArray();
        Connection conn = null; PreparedStatement ps = null; ResultSet rs = null; PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement(
                "SELECT a.arrival_seq, p.name AS app_name, d.name AS contract_name, a.sender_node_id, a.file_name, a.file_size_bytes, " +
                "a.received_at, a.acknowledged_at, a.webhook_status, a.webhook_attempts, a.webhook_last_error, a.trace_id " +
                "FROM app_arrivals a JOIN apps p ON p.id = a.app_id JOIN data_contracts d ON d.contract_id = a.contract_id " +
                (pendingOnly ? "WHERE a.acknowledged_at IS NULL " : "") + "ORDER BY a.arrival_seq DESC LIMIT ?");
            ps.setInt(1, limit);
            rs = ps.executeQuery();
            while (rs.next()) {
                JSONObject o = new JSONObject();
                o.put("arrival_seq", rs.getLong("arrival_seq"));
                o.put("app_name", rs.getString("app_name"));
                o.put("contract_name", rs.getString("contract_name"));
                o.put("sender_node_id", rs.getString("sender_node_id"));
                o.put("file_name", rs.getString("file_name"));
                o.put("file_size_bytes", rs.getLong("file_size_bytes"));
                o.put("received_at", rs.getTimestamp("received_at").toInstant().toString());
                o.put("acknowledged_at", rs.getTimestamp("acknowledged_at") == null ? null : rs.getTimestamp("acknowledged_at").toInstant().toString());
                o.put("webhook_status", rs.getString("webhook_status"));
                o.put("webhook_attempts", rs.getInt("webhook_attempts"));
                o.put("webhook_last_error", rs.getString("webhook_last_error"));
                o.put("trace_id", rs.getString("trace_id"));
                arr.add(o);
            }
        } finally { pool.cleanup(rs, ps, conn); }
        return arr;
    }

    private JSONObject listTransfersFromDb(JSONObject input) throws SQLException {
        JSONObject response = new JSONObject(); JSONArray arr = new JSONArray();
        Connection conn = null; PreparedStatement pstmt = null; ResultSet rs = null; PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            String localId = "";
            ResultSet idRs = conn.prepareStatement("SELECT node_id FROM node_config LIMIT 1").executeQuery();
            if (idRs.next()) localId = idRs.getString(1);
            idRs.close();

            // Console groups: Pending = waiting or in flight, Completed = delivered (outgoing) or received
            // (incoming), Failed. An exact status is still accepted.
            String status = (input != null) ? (String) input.get("status") : "";
            String[] statuses;
            if (status == null || status.isEmpty()) statuses = null;
            else if ("Pending".equals(status)) statuses = new String[]{"Pending", "Processing"};
            else if ("Completed".equals(status)) statuses = new String[]{"Delivered", "Received"};
            else statuses = new String[]{status};

            StringBuilder sql = new StringBuilder("SELECT t.*, c.name as contract_name FROM data_transfers t LEFT JOIN data_contracts c ON t.contract_id = c.contract_id WHERE 1=1");
            if (statuses != null) {
                sql.append(" AND t.status IN (");
                for (int i = 0; i < statuses.length; i++) sql.append(i == 0 ? "?" : ",?");
                sql.append(")");
            }
            // Optional narrowing used by the Consent screen: one contract by name, and a larger page.
            String contractName = (input != null && input.get("contract_name") != null) ? input.get("contract_name").toString() : "";
            if (!contractName.isEmpty()) sql.append(" AND c.name = ?");
            int limit = 50;
            if (input != null && input.get("limit") instanceof Number) limit = (int) Math.max(1, Math.min(500, ((Number) input.get("limit")).longValue()));
            sql.append(" ORDER BY t.start_time DESC LIMIT ").append(limit);

            pstmt = conn.prepareStatement(sql.toString());
            int pi = 1;
            if (statuses != null) for (String st : statuses) pstmt.setString(pi++, st);
            if (!contractName.isEmpty()) pstmt.setString(pi++, contractName);
            rs = pstmt.executeQuery();
            while (rs.next()) {
                JSONObject t = new JSONObject();
                String sender = rs.getString("sender_node_id");
                boolean isOutgoing = sender != null && sender.equals(localId);
                t.put("transfer_id", rs.getString("transfer_id"));
                t.put("file_name", rs.getString("file_name"));
                t.put("contract_id", rs.getString("contract_id"));
                t.put("contract_name", rs.getString("contract_name"));
                t.put("status", rs.getString("status"));
                t.put("error_message", rs.getString("error_message"));
                t.put("trace_id", rs.getString("trace_id"));
                t.put("attempts", rs.getInt("retry_count"));   // tries that have failed so far (C6)
                t.put("next_retry_at", rs.getTimestamp("next_retry_at") == null ? null : rs.getTimestamp("next_retry_at").toInstant().toString());
                t.put("direction", isOutgoing ? "Outgoing" : "Incoming");
                t.put("peer_node_id", isOutgoing ? rs.getString("receiver_node_id") : sender);
                t.put("start_time", rs.getTimestamp("start_time").toString());
                arr.add(t);
            }
            rs.close(); pstmt.close();

            // Totals for the console's filter badges (independent of the filter and the 50-row page)
            JSONObject counts = new JSONObject();
            long pending = 0, completed = 0, failed = 0;
            pstmt = conn.prepareStatement("SELECT status, COUNT(*) FROM data_transfers GROUP BY status");
            rs = pstmt.executeQuery();
            while (rs.next()) {
                String st = rs.getString(1); long n = rs.getLong(2);
                if ("Pending".equals(st) || "Processing".equals(st)) pending += n;
                else if ("Delivered".equals(st) || "Received".equals(st)) completed += n;
                else if ("Failed".equals(st)) failed += n;
            }
            counts.put("all", pending + completed + failed);
            counts.put("pending", pending); counts.put("completed", completed); counts.put("failed", failed);

            response.put("success", true); response.put("data", arr); response.put("counts", counts);
        } finally { pool.cleanup(rs, pstmt, conn); }
        return response;
    }

    /**
     * Builds a human-readable actor label: "Full Name (email)" when both are available,
     * falling back to just email or "SYSTEM".
     */
    private String resolveActor(HttpServletRequest req) {
        String email = InputProcessor.getEmail(req);
        String name  = InputProcessor.getName(req);
        if (email == null || email.isEmpty()) return "SYSTEM";
        if (name != null && !name.isEmpty() && !name.equals(email)) return name + " (" + email + ")";
        return email;
    }

    private void logAudit(String type, String severity, String actor, String entityId, JSONObject details, HttpServletRequest req) {
        Connection conn = null; PreparedStatement pstmt = null; PoolDB pool = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            String sql = "INSERT INTO audit_logs (log_id, timestamp, event_type, severity, actor_type, actor_id, entity_type, entity_id, details, origin_ip) " +
                         "VALUES (?, NOW(), ?, ?, ?, ?, 'TRANSFER', ?, ?::jsonb, ?::inet)";
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, UUID.randomUUID());
            pstmt.setString(2, type);
            pstmt.setString(3, severity);
            String actorId = (actor == null || actor.isEmpty()) ? "SYSTEM" : actor;
            pstmt.setString(4, "P2P_PROTOCOL".equals(actorId) || actorId.contains("_") ? "SYSTEM" : "USER");
            pstmt.setString(5, actorId);
            if (entityId != null && !entityId.trim().isEmpty()) {
                pstmt.setObject(6, UUID.fromString(entityId.trim()));
            } else {
                pstmt.setNull(6, Types.OTHER);
            }
            pstmt.setString(7, details != null ? details.toJSONString() : "{}");
            pstmt.setString(8, req.getRemoteAddr());
            pstmt.executeUpdate();
        } catch (Exception e) {
            System.err.println("[DXManager] Audit persistence failed: " + e.getMessage());
        } finally {
            pool.cleanup(null, pstmt, conn);
        }
    }

    private JSONObject executeSyncRequestAdmin(JSONObject input) throws Exception {
        String contractIdStr = (String) input.get("contract_id");
        if (contractIdStr == null) throw new IllegalArgumentException("contract_id required.");
        JSONObject requestPayload = (JSONObject) input.get("request_payload");
        if (requestPayload == null) throw new IllegalArgumentException("request_payload required.");
        String idempotencyKey = input.get("idempotency_key") != null ? input.get("idempotency_key").toString() : null;
        return SyncEngine.getInstance().executeSyncRequest(UUID.fromString(contractIdStr), requestPayload, idempotencyKey,
                org.tsicoop.dxnode.delivery.Trace.normalize(input.get("trace_id")), org.tsicoop.dxnode.delivery.Deadline.parseBudget(input.get("deadline_ms")));
    }

    private JSONObject listSyncAuditLogs(JSONObject input) throws SQLException {
        JSONObject response = new JSONObject(); JSONArray arr = new JSONArray();
        Connection conn = null; PreparedStatement pstmt = null; ResultSet rs = null; PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            String localId = "";
            try (ResultSet idRs = conn.prepareStatement("SELECT node_id FROM node_config LIMIT 1").executeQuery()) {
                if (idRs.next()) localId = idRs.getString(1);
            }
            String status     = (input != null && input.get("status") != null)      ? input.get("status").toString()      : null;
            String contractId = (input != null && input.get("contract_id") != null) ? input.get("contract_id").toString() : null;
            String traceFilter = (input != null && input.get("trace_id") != null) ? input.get("trace_id").toString() : null;
            StringBuilder sql = new StringBuilder(
                "SELECT l.*, c.name AS contract_name FROM sync_audit_log l " +
                "LEFT JOIN data_contracts c ON l.contract_id = c.contract_id WHERE 1=1");
            if (status     != null && !status.isEmpty())     sql.append(" AND l.status = ?");
            if (contractId != null && !contractId.isEmpty()) sql.append(" AND l.contract_id = ?::uuid");
            if (traceFilter != null && !traceFilter.isEmpty()) sql.append(" AND l.trace_id = ?");
            sql.append(" ORDER BY l.timestamp DESC LIMIT 50");
            pstmt = conn.prepareStatement(sql.toString());
            int idx = 1;
            if (status     != null && !status.isEmpty())     pstmt.setString(idx++, status);
            if (contractId != null && !contractId.isEmpty()) pstmt.setString(idx++, contractId);
            if (traceFilter != null && !traceFilter.isEmpty()) pstmt.setString(idx, traceFilter);
            rs = pstmt.executeQuery();
            while (rs.next()) {
                JSONObject l = new JSONObject();
                l.put("log_id",          rs.getString("log_id"));
                l.put("contract_id",     rs.getString("contract_id"));
                l.put("contract_name",   rs.getString("contract_name"));
                String senderNid   = rs.getString("sender_node_id");
                String receiverNid = rs.getString("receiver_node_id");
                l.put("sender_node_id",      senderNid);
                l.put("receiver_node_id",    receiverNid);
                l.put("counterparty_node_id", localId.equals(senderNid) ? receiverNid : senderNid);
                l.put("duration_ms",     rs.getLong("duration_ms"));
                l.put("status",          rs.getString("status"));
                l.put("idempotency_key", rs.getString("idempotency_key"));
                l.put("trace_id",        rs.getString("trace_id"));
                l.put("error_detail",    rs.getString("error_detail"));
                l.put("timestamp",       rs.getTimestamp("timestamp").toString());
                try { l.put("request_payload",  new JSONParser().parse(rs.getString("request_payload"))); }  catch (Exception ignored) {}
                try { l.put("response_payload", new JSONParser().parse(rs.getString("response_payload"))); } catch (Exception ignored) {}
                arr.add(l);
            }
            response.put("success", true); response.put("data", arr);
        } finally { pool.cleanup(rs, pstmt, conn); }
        return response;
    }

    @Override public boolean validate(String m, HttpServletRequest req, HttpServletResponse res) { return true; }
    @Override public void get(HttpServletRequest req, HttpServletResponse res) {}
    @Override public void put(HttpServletRequest req, HttpServletResponse res) {}
    @Override public void delete(HttpServletRequest req, HttpServletResponse res) {}
}