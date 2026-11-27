package org.tsicoop.dxnode.role;

import org.tsicoop.dxnode.framework.PoolDB;
import org.tsicoop.dxnode.registry.RegistryNode.Role;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

/** The node's own role: parsed at initialisation, read from {@code node_config}, never changed (db/06_node_role.sql). */
public final class NodeRoles {

    private NodeRoles() {}

    /** Parses an init parameter. A role is mandatory; there is no default and no legacy value. */
    public static Role parse(String value) {
        if (value == null || value.trim().isEmpty()) throw new IllegalArgumentException("node_role is required (CM, DF or DP).");
        switch (value.trim()) {
            case "CM": return Role.CM;
            case "DF": return Role.DF;
            case "DP": return Role.DP;
            default: throw new IllegalArgumentException("node_role must be CM, DF or DP, not '" + value + "'.");
        }
    }

    /** This node's configured role, or null when the node is not initialised yet. */
    public static Role current() throws Exception {
        PoolDB pool = new PoolDB(); Connection c = null; PreparedStatement ps = null; ResultSet rs = null;
        try {
            c = pool.getConnection();
            ps = c.prepareStatement("SELECT node_role FROM node_config LIMIT 1");
            rs = ps.executeQuery();
            return rs.next() ? parse(rs.getString(1)) : null;
        } finally { pool.cleanup(rs, ps, c); }
    }
}
