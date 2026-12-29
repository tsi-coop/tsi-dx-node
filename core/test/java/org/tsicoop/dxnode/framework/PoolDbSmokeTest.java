package org.tsicoop.dxnode.framework;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.testsupport.TestDb;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** Phase 0b: proves the harness works, and that production DB code runs against the embedded database. */
class PoolDbSmokeTest {

    @BeforeAll static void start() throws Exception { TestDb.start(); }
    @BeforeEach void clean() throws Exception { TestDb.reset(); }

    @Test
    void poolDb_connectsToEmbeddedPostgres_andSchemaIsPresent() throws Exception {
        PoolDB pool = new PoolDB();
        try (Connection c = pool.getConnection(); Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT count(*) FROM node_config")) {
            assertTrue(rs.next());
        }
    }
}
