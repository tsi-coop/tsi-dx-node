package org.tsicoop.dxnode.profile;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.tsicoop.dxnode.framework.PoolDB;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Makes a {@link ReconcilePlan} true in the database, in one transaction, and is safe to run again.
 *
 * Profile contracts are marked {@code metadata.system = true}, so the existing console and API already refuse to edit,
 * invite to, or suspend them. Their terms are written once: an existing contract is never rewritten, only
 * un-retired. Contracts that are no longer planned are Retired and their participants Suspended; data contracts
 * (no {@code profile_version} in metadata) are never touched.
 */
public final class ContractStore {

    private static final ObjectMapper M = new ObjectMapper();

    private ContractStore() {}

    public static void apply(ReconcilePlan plan) throws Exception {
        PoolDB pool = new PoolDB(false);
        Connection c = null;
        try {
            c = pool.getConnection();
            for (ReconcilePlan.Contract k : plan.contracts()) {
                upsertContract(c, k);
                Set<String> active = new HashSet<>();
                for (ReconcilePlan.Participant p : k.participants) {
                    upsertParticipant(c, k.id, p.nodeId, p.active ? "Active" : "Suspended");
                    if (p.active) active.add(p.nodeId);
                }
                // A participant row that is no longer planned as active (the relationship no longer holds) is suspended.
                suspendOthers(c, k.id, active);
            }
            retireUnplanned(c, plan.ids());
            c.commit();
        } catch (Exception e) {
            if (c != null) c.rollback();
            throw e;
        } finally { pool.cleanup(null, null, c); }
    }

    private static void upsertContract(Connection c, ReconcilePlan.Contract k) throws Exception {
        Service s = k.service;
        ObjectNode meta = M.createObjectNode();
        meta.put("format", "json").put("system", true).put("profile_version", k.profileVersion).put("service", s.id)
            .put("owner_role", s.ownerRole.name()).put("relationship", s.relationship.text).put("lane", s.lane.name().toLowerCase())
            .put("ordering", s.ordering).put("idempotency_key", s.idempotencyKey);
        if (s.timeoutMs != null) meta.put("sync_timeout_ms", s.timeoutMs);
        if (s.responseSchema != null) meta.set("response_schema", s.responseSchema);
        if (s.retry != null) meta.set("retry", s.retry);
        try (PreparedStatement ps = c.prepareStatement(
                "INSERT INTO data_contracts (contract_id, name, version, receiver_node_id, schema_definition, metadata, " +
                "pii_fields, interaction_type, retention_policy_days, status, updated_at) " +
                "VALUES (?, ?, ?, ?, ?::jsonb, ?::jsonb, ?, ?, NULL, 'Active', NOW()) " +
                // Terms are frozen: an existing contract keeps its schema and metadata. Only a retired one comes back.
                "ON CONFLICT (contract_id) DO UPDATE SET status = 'Active', updated_at = NOW() WHERE data_contracts.status = 'Retired'")) {
            ps.setObject(1, k.id);
            ps.setString(2, s.id);
            ps.setString(3, k.profileVersion);
            ps.setString(4, k.ownerNodeId);
            ps.setString(5, s.requestSchema.toString());
            ps.setString(6, meta.toString());
            ps.setArray(7, c.createArrayOf("text", new String[0]));
            ps.setString(8, s.lane.name().toLowerCase());
            ps.executeUpdate();
        }
    }

    private static void upsertParticipant(Connection c, UUID id, String nodeId, String status) throws Exception {
        try (PreparedStatement ps = c.prepareStatement(
                "INSERT INTO contract_participants (contract_id, node_id, status) VALUES (?, ?, ?) " +
                "ON CONFLICT (contract_id, node_id) DO UPDATE SET status = EXCLUDED.status")) {
            ps.setObject(1, id); ps.setString(2, nodeId); ps.setString(3, status);
            ps.executeUpdate();
        }
    }

    private static void suspendOthers(Connection c, UUID id, Set<String> keepActive) throws Exception {
        List<String> current = new ArrayList<>();
        try (PreparedStatement ps = c.prepareStatement("SELECT node_id FROM contract_participants WHERE contract_id = ? AND status = 'Active'")) {
            ps.setObject(1, id);
            try (ResultSet rs = ps.executeQuery()) { while (rs.next()) current.add(rs.getString(1)); }
        }
        for (String n : current) {
            if (keepActive.contains(n)) continue;
            try (PreparedStatement ps = c.prepareStatement("UPDATE contract_participants SET status = 'Suspended' WHERE contract_id = ? AND node_id = ?")) {
                ps.setObject(1, id); ps.setString(2, n);
                ps.executeUpdate();
            }
        }
    }

    private static void retireUnplanned(Connection c, Set<UUID> planned) throws Exception {
        List<UUID> stale = new ArrayList<>();
        try (PreparedStatement ps = c.prepareStatement(
                "SELECT contract_id FROM data_contracts WHERE metadata->>'profile_version' IS NOT NULL AND status <> 'Retired'");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) { UUID id = (UUID) rs.getObject(1); if (!planned.contains(id)) stale.add(id); }
        }
        for (UUID id : stale) {
            try (PreparedStatement ps = c.prepareStatement("UPDATE data_contracts SET status = 'Retired', updated_at = NOW() WHERE contract_id = ?")) {
                ps.setObject(1, id); ps.executeUpdate();
            }
            try (PreparedStatement ps = c.prepareStatement("UPDATE contract_participants SET status = 'Suspended' WHERE contract_id = ? AND status = 'Active'")) {
                ps.setObject(1, id); ps.executeUpdate();
            }
        }
    }
}
