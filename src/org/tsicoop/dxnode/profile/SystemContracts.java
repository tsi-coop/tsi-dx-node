package org.tsicoop.dxnode.profile;

import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.tsicoop.dxnode.framework.PoolDB;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.UUID;

/**
 * Contracts the node creates itself from the profile carry {@code metadata.system = true}. They are read-only:
 * never edited, suspended by hand, or given invitations. Their terms come from the profile and change only by a new
 * profile version.
 */
public final class SystemContracts {

    private SystemContracts() {}

    public static boolean isSystem(JSONObject metadata) {
        return metadata != null && Boolean.TRUE.equals(metadata.get("system"));
    }

    public static boolean isSystemContract(UUID contractId) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null; PreparedStatement ps = null; ResultSet rs = null;
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement("SELECT metadata FROM data_contracts WHERE contract_id = ?");
            ps.setObject(1, contractId);
            rs = ps.executeQuery();
            if (!rs.next() || rs.getString(1) == null) return false;
            return isSystem((JSONObject) new JSONParser().parse(rs.getString(1)));
        } catch (SQLException e) {
            throw e;
        } catch (Exception e) {
            return false;
        } finally { pool.cleanup(rs, ps, conn); }
    }
}
