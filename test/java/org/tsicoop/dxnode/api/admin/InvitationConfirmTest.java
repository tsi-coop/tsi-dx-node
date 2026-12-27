package org.tsicoop.dxnode.api.admin;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.tsicoop.dxnode.testsupport.TestDb;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Only an open invitation can be accepted: a suspended or declined participant cannot bring itself back. */
class InvitationConfirmTest {

    private static final UUID CONTRACT = UUID.fromString("22222222-2222-2222-2222-222222222222");

    @BeforeAll static void start() throws Exception { TestDb.start(); }

    @BeforeEach void setUp() throws Exception {
        TestDb.reset();
        exec("INSERT INTO data_contracts (contract_id, name, receiver_node_id, schema_definition, metadata, pii_fields, interaction_type, status) "
                + "VALUES ('" + CONTRACT + "', 'c', 'me', '{}'::jsonb, '{}'::jsonb, '{}', 'async', 'Draft')");
    }

    private static void exec(String sql) throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement()) { st.executeUpdate(sql); }
    }
    private static String scalar(String sql) throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) { return rs.next() ? rs.getString(1) : null; }
    }
    private static void participant(String status) throws Exception {
        exec("INSERT INTO contract_participants (contract_id, node_id, status) VALUES ('" + CONTRACT + "', 'peer', '" + status + "')");
    }
    private static String participantStatus() throws Exception {
        return scalar("SELECT status FROM contract_participants WHERE contract_id = '" + CONTRACT + "' AND node_id = 'peer'");
    }
    private static String contractStatus() throws Exception {
        return scalar("SELECT status FROM data_contracts WHERE contract_id = '" + CONTRACT + "'");
    }

    @Test
    void invited_becomesActive_andARepeatIsAcknowledged() throws Exception {
        participant("Invited");
        DataContract.confirmInvitation(CONTRACT, "peer");
        assertEquals("Active", participantStatus());
        assertEquals("Active", contractStatus());
        assertDoesNotThrow(() -> DataContract.confirmInvitation(CONTRACT, "peer"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"Suspended", "Rejected"})
    void closedInvitation_isRefused_andNothingChanges(String status) throws Exception {
        participant(status);
        assertThrows(IllegalStateException.class, () -> DataContract.confirmInvitation(CONTRACT, "peer"));
        assertEquals(status, participantStatus());
        assertEquals("Draft", contractStatus());
    }

    @Test
    void nodeThatWasNeverInvited_cannotActivateTheContract() throws Exception {
        assertThrows(IllegalStateException.class, () -> DataContract.confirmInvitation(CONTRACT, "stranger"));
        assertEquals("Draft", contractStatus());
    }
}
