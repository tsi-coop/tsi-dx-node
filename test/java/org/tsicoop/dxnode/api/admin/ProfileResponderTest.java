package org.tsicoop.dxnode.api.admin;

import org.json.simple.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.tsicoop.dxnode.framework.NodeClock;
import org.tsicoop.dxnode.profile.ContractIds;
import org.tsicoop.dxnode.profile.ContractStore;
import org.tsicoop.dxnode.profile.ProfileReconciler;
import org.tsicoop.dxnode.registry.RegistryClient;
import org.tsicoop.dxnode.registry.RegistrySnapshot;
import org.tsicoop.dxnode.testsupport.MockRegistry;
import org.tsicoop.dxnode.testsupport.MutableClock;
import org.tsicoop.dxnode.testsupport.TestDb;
import org.tsicoop.dxnode.testsupport.TestProfiles;

import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** A sync service from the profile has no responder; the host node sets it locally (set_profile_responder). */
class ProfileResponderTest {

    @TempDir Path dir;
    private MutableClock clock;

    @BeforeAll static void start() throws Exception { TestDb.start(); }

    @BeforeEach void setUp() throws Exception {
        TestDb.reset();
        clock = MutableClock.at("2026-11-27T10:00:00Z");
        NodeClock.set(clock);
    }
    @AfterEach void restore() { NodeClock.reset(); }

    private static String scalar(String sql) throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) { return rs.next() ? rs.getString(1) : null; }
    }

    /** Applies the profile as node {@code nodeId} (a CM or DF) and makes the database say that is the local node. */
    private void applyAs(String nodeId, String role) throws Exception {
        MockRegistry reg = MockRegistry.w1(clock, dir);
        reg.publish();
        RegistryClient c = reg.client(RegistryClient.Mode.TEST);
        assertTrue(c.refresh().accepted);
        RegistrySnapshot s = c.snapshot();
        ContractStore.apply(ProfileReconciler.plan(s.node(nodeId), s, TestProfiles.set("1")));
        try (Connection k = TestDb.connection(); Statement st = k.createStatement()) {
            st.executeUpdate("INSERT INTO node_config (node_id, fqdn, network_port, storage_active_path, storage_archive_path, node_role) "
                    + "VALUES ('" + nodeId + "', 'n.test', 8080, '/a', '/b', '" + role + "')");
        }
    }

    @Test
    void theHostSetsTheResponder_andGetsTheSecretOnce() throws Exception {
        applyAs("cm-a", "CM");
        UUID id = ContractIds.forService("1", "relay.consent.decision", "cm-a");
        assertNull(scalar("SELECT metadata->>'sync_responder_url' FROM data_contracts WHERE contract_id = '" + id + "'"));

        JSONObject first = DataContract.setProfileResponder(id, "http://app:8080/relay");
        assertEquals("http://app:8080/relay", scalar("SELECT metadata->>'sync_responder_url' FROM data_contracts WHERE contract_id = '" + id + "'"));
        String secret = (String) first.get("sync_responder_secret");
        assertTrue(secret.matches("[0-9a-f]{64}"));

        JSONObject second = DataContract.setProfileResponder(id, "http://app:8080/relay2");
        assertNull(second.get("sync_responder_secret"), "the secret is shown once");
        assertEquals(secret, scalar("SELECT metadata->>'sync_responder_secret' FROM data_contracts WHERE contract_id = '" + id + "'"));
        assertEquals("http://app:8080/relay2", scalar("SELECT metadata->>'sync_responder_url' FROM data_contracts WHERE contract_id = '" + id + "'"));
    }

    @Test
    void theTermsStayFrozen() throws Exception {
        applyAs("cm-a", "CM");
        UUID id = ContractIds.forService("1", "relay.consent.decision", "cm-a");
        String before = scalar("SELECT schema_definition::text || (metadata - 'sync_responder_url' - 'sync_responder_secret')::text FROM data_contracts WHERE contract_id = '" + id + "'");
        DataContract.setProfileResponder(id, "http://app:8080/relay");
        assertEquals(before, scalar("SELECT schema_definition::text || (metadata - 'sync_responder_url' - 'sync_responder_secret')::text FROM data_contracts WHERE contract_id = '" + id + "'"));
    }

    @Test
    void refusals() throws Exception {
        applyAs("cm-a", "CM");
        UUID sync = ContractIds.forService("1", "relay.consent.decision", "cm-a");
        UUID async = ContractIds.forService("1", "cm.consent.withdraw", "cm-a");
        UUID partnerCopy = ContractIds.forService("1", "relay.consent.decision", "cm-b");
        assertThrows(IllegalArgumentException.class, () -> DataContract.setProfileResponder(sync, "ftp://x"));
        assertThrows(IllegalArgumentException.class, () -> DataContract.setProfileResponder(async, "http://app/x"), "async has no responder");
        assertThrows(IllegalStateException.class, () -> DataContract.setProfileResponder(partnerCopy, "http://app/x"), "only the host");
        assertThrows(IllegalArgumentException.class, () -> DataContract.setProfileResponder(UUID.randomUUID(), "http://app/x"));
    }
}
