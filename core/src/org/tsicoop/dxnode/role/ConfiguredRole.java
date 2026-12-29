package org.tsicoop.dxnode.role;

import org.tsicoop.dxnode.framework.PoolDB;
import org.tsicoop.dxnode.protocol.Protocol;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

/** The node's own role: read from {@code node_config}, never changed (db/06_node_role.sql). */
public final class ConfiguredRole {

    private ConfiguredRole() {}

    /** This node's configured role, or null when the node is not initialised yet. */
    public static String current() throws Exception {
        PoolDB pool = new PoolDB(); Connection c = null; PreparedStatement ps = null; ResultSet rs = null;
        try {
            c = pool.getConnection();
            ps = c.prepareStatement("SELECT node_role FROM node_config LIMIT 1");
            rs = ps.executeQuery();
            return rs.next() ? Protocol.require().parseRole(rs.getString(1)) : null;
        } finally { pool.cleanup(rs, ps, c); }
    }
}
