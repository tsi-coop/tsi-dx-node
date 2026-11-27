package org.tsicoop.dxnode.role;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.registry.RegistryNode.Role;
import org.tsicoop.dxnode.testsupport.TestDb;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.*;

/** Spec UT-ROL-01, 02, 13: the role is mandatory, immutable in the database, and separate from console roles. */
class NodeRoleDbTest {

    @BeforeAll static void start() throws Exception { TestDb.start(); }
    @BeforeEach void clean() throws Exception { TestDb.reset(); }

    private static void insertNode(String role) throws SQLException {
        try (Connection c = TestDb.connection(); PreparedStatement ps = c.prepareStatement(
                "INSERT INTO node_config (node_id, fqdn, network_port, storage_active_path, storage_archive_path, node_role) VALUES ('n', 'n.test', 8080, '/a', '/b', ?)")) {
            ps.setString(1, role);
            ps.executeUpdate();
        }
    }

    private static void exec(String sql) throws SQLException {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement()) { st.executeUpdate(sql); }
    }

    /** UT-ROL-01 */
    @Test
    void role_isMandatory_andHasNoLegacyValue() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> NodeRoles.parse(null));
        assertThrows(IllegalArgumentException.class, () -> NodeRoles.parse(" "));
        assertThrows(IllegalArgumentException.class, () -> NodeRoles.parse("LEGACY"));
        assertThrows(IllegalArgumentException.class, () -> NodeRoles.parse("cm"));
        assertEquals(Role.DP, NodeRoles.parse("DP"));
        assertThrows(SQLException.class, () -> insertNode(null), "no role, no node");
        assertThrows(SQLException.class, () -> insertNode("LEGACY"));
        insertNode("CM");
        assertEquals(Role.CM, NodeRoles.current());
    }

    /** UT-ROL-02 */
    @Test
    void role_cannotBeChangedOrDeleted_inTheDatabase() throws Exception {
        insertNode("DF");
        SQLException change = assertThrows(SQLException.class, () -> exec("UPDATE node_config SET node_role = 'CM'"));
        assertTrue(change.getMessage().contains("immutable"), change.getMessage());
        assertThrows(SQLException.class, () -> exec("DELETE FROM node_config"), "delete-and-reinsert would be a way round");
        exec("UPDATE node_config SET fqdn = 'moved.test'");               // other fields still change
        exec("UPDATE node_config SET node_role = 'DF'");                  // writing the same role is harmless
        assertEquals(Role.DF, NodeRoles.current());
    }

    @Test
    void role_isNullBeforeInitialisation() throws Exception {
        assertNull(NodeRoles.current());
    }

    /** UT-ROL-13 */
    @Test
    void nodeRole_isSeparateFromTheConsoleUserRoles() throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT count(*) FROM information_schema.columns WHERE table_name = 'roles' AND column_name = 'node_role'")) {
            rs.next();
            assertEquals(0, rs.getInt(1), "the console roles table must not carry node_role");
        }
        try (Connection c = TestDb.connection(); Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT count(*) FROM information_schema.columns WHERE table_name = 'users' AND column_name = 'role_id'")) {
            rs.next();
            assertEquals(1, rs.getInt(1), "console users keep their role_id");
        }
    }
}
