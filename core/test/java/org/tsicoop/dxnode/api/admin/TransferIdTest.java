package org.tsicoop.dxnode.api.admin;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.testsupport.TestDb;

import java.sql.Connection;
import java.sql.Statement;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** The transfer id names where a payload is stored, so a peer cannot reuse one that belongs to another transfer. */
class TransferIdTest {

    @BeforeAll static void start() throws Exception { TestDb.start(); TestDb.reset(); }

    @Test
    void anIdIsOnlyReusableByItsOwnSenderAndContract() throws Exception {
        UUID id = UUID.randomUUID(), contract = UUID.randomUUID(), other = UUID.randomUUID();
        try (Connection c = TestDb.connection(); Statement st = c.createStatement()) {
            st.executeUpdate("INSERT INTO data_contracts (contract_id, name, receiver_node_id, schema_definition, metadata, pii_fields, interaction_type, status) "
                    + "VALUES ('" + contract + "', 'c', 'me', '{}'::jsonb, '{}'::jsonb, '{}', 'async', 'Active')");
            st.executeUpdate("INSERT INTO data_transfers (transfer_id, contract_id, sender_node_id, receiver_node_id, file_name, file_size_bytes, file_checksum, sequence_number, message_timestamp, status) "
                    + "VALUES ('" + id + "', '" + contract + "', 'peer', 'me', 'a.json', 2, 'x', 0, NOW(), 'Received')");
        }
        assertFalse(DXManager.transferIdTaken(id, "peer", contract));
        assertFalse(DXManager.transferIdTaken(UUID.randomUUID(), "anyone", contract));
        assertTrue(DXManager.transferIdTaken(id, "another", contract));
        assertTrue(DXManager.transferIdTaken(id, "peer", other));
    }
}
