package org.tsicoop.dxnode.protocol;

import org.tsicoop.dxnode.framework.PoolDB;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

/** The protocol stored at first setup (db/10_protocol.sql). A node set up for one never runs another (NODE-021). */
public final class StoredProtocol {

    private StoredProtocol() {}

    /**
     * Does nothing before first setup.
     *
     * @throws IllegalStateException when the database holds a protocol other than the installed pack's
     */
    public static void verify() throws Exception {
        String installed = Protocol.require().id();
        PoolDB pool = new PoolDB(); Connection c = null; PreparedStatement ps = null; ResultSet rs = null;
        try {
            c = pool.getConnection();
            ps = c.prepareStatement("SELECT protocol FROM node_config LIMIT 1");
            rs = ps.executeQuery();
            if (rs.next() && !installed.equals(rs.getString(1))) {
                throw new IllegalStateException("This database was set up for the '" + rs.getString(1) + "' protocol, but "
                        + "TSI_DX_NODE_PROTOCOL selects '" + installed + "'. The protocol cannot be changed.");
            }
        } finally { pool.cleanup(rs, ps, c); }
    }
}
