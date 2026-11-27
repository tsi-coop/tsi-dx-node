package org.tsicoop.dxnode.framework;

import org.json.simple.JSONObject;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Types;
import java.util.UUID;

/**
 * Writes an event to {@code audit_logs} from code that has no HTTP request (background work). The timestamp comes from
 * {@link NodeClock}. Failure to write is reported to stderr and never thrown: an audit problem must not undo the work
 * it describes.
 */
public final class AuditEvents {

    private AuditEvents() {}

    public static void record(String eventType, String severity, String actorId, String entityType, UUID entityId, JSONObject details) {
        PoolDB pool = null; Connection conn = null; PreparedStatement ps = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            ps = conn.prepareStatement(
                "INSERT INTO audit_logs (log_id, timestamp, event_type, severity, actor_type, actor_id, entity_type, entity_id, details) " +
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb)");
            ps.setObject(1, UUID.randomUUID());
            ps.setTimestamp(2, NodeClock.timestamp());
            ps.setString(3, eventType);
            ps.setString(4, severity);
            ps.setString(5, "SYSTEM");
            ps.setString(6, actorId == null || actorId.isEmpty() ? "SYSTEM" : actorId);
            ps.setString(7, entityType);
            if (entityId == null) ps.setNull(8, Types.OTHER); else ps.setObject(8, entityId);
            ps.setString(9, details == null ? "{}" : details.toJSONString());
            ps.executeUpdate();
        } catch (Exception e) {
            System.err.println("[AuditEvents] could not record " + eventType + ": " + e.getMessage());
        } finally {
            try { if (pool != null) pool.cleanup(null, ps, conn); } catch (Exception ignored) {}
        }
    }
}
