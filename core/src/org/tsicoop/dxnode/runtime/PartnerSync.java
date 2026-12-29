package org.tsicoop.dxnode.runtime;

import org.tsicoop.dxnode.artefact.Jwk;
import org.tsicoop.dxnode.framework.PoolDB;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.registry.RegistrySnapshot;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Keeps the {@code partners} table as a cache of the registry. The registry is the only trust source: every other
 * node in the snapshot becomes a partner (Active while routable, Inactive otherwise) with the transport public key
 * the registry publishes, and any partner row the registry no longer lists is made Inactive. The existing peer
 * signature check reads this table, so a registry change reaches it on the next sync.
 */
public final class PartnerSync {

    private PartnerSync() {}

    public static void apply(RegistrySnapshot snapshot, String localNodeId) throws Exception {
        PoolDB pool = new PoolDB(false);
        Connection c = null;
        try {
            c = pool.getConnection();
            Set<String> listed = new HashSet<>();
            for (RegistryNode n : snapshot.nodes()) {
                if (n.nodeId.equals(localNodeId)) continue;
                listed.add(n.nodeId);
                PublicKey key = Jwk.fromJwk(n.transportPublicKey);
                String pem = "-----BEGIN PUBLIC KEY-----\n"
                        + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(key.getEncoded()) + "\n-----END PUBLIC KEY-----\n";
                String fingerprint = hex(MessageDigest.getInstance("SHA-256").digest(key.getEncoded()));
                try (PreparedStatement ps = c.prepareStatement(
                        "INSERT INTO partners (node_id, name, fqdn, public_key_pem, public_key_fingerprint, status) VALUES (?, ?, ?, ?, ?, ?) " +
                        "ON CONFLICT (node_id) DO UPDATE SET name = EXCLUDED.name, fqdn = EXCLUDED.fqdn, public_key_pem = EXCLUDED.public_key_pem, " +
                        "public_key_fingerprint = EXCLUDED.public_key_fingerprint, status = EXCLUDED.status, updated_at = NOW()")) {
                    ps.setString(1, n.nodeId);
                    ps.setString(2, n.nodeId + " (" + n.roleNames() + ")");
                    ps.setString(3, n.fqdn);
                    ps.setString(4, pem);
                    ps.setString(5, fingerprint);
                    ps.setString(6, n.routable() ? "Active" : "Inactive");
                    ps.executeUpdate();
                }
            }
            List<String> existing = new ArrayList<>();
            try (PreparedStatement ps = c.prepareStatement("SELECT node_id FROM partners WHERE status <> 'Inactive'");
                 ResultSet rs = ps.executeQuery()) { while (rs.next()) existing.add(rs.getString(1)); }
            for (String id : existing) {
                if (listed.contains(id)) continue;
                try (PreparedStatement ps = c.prepareStatement("UPDATE partners SET status = 'Inactive', updated_at = NOW() WHERE node_id = ?")) {
                    ps.setString(1, id);
                    ps.executeUpdate();
                }
            }
            c.commit();
        } catch (Exception e) {
            if (c != null) c.rollback();
            throw e;
        } finally { pool.cleanup(null, null, c); }
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
