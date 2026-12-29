package org.tsicoop.dxnode.runtime;

import org.tsicoop.dxnode.protocol.ErrorCodes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.tsicoop.dxnode.artefact.ArtefactException;
import org.tsicoop.dxnode.framework.NodeClock;
import org.tsicoop.dxnode.registry.RegistryClient;
import org.tsicoop.dxnode.registry.RegistryException;
import org.tsicoop.dxnode.role.Role;
import org.tsicoop.dxnode.role.RoleException;
import org.tsicoop.dxnode.testsupport.MockRegistry;
import org.tsicoop.dxnode.testsupport.MutableClock;
import org.tsicoop.dxnode.testsupport.TestDb;
import org.tsicoop.dxnode.testsupport.TestProfiles;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Duration;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** The running node: registry refresh, reconcile, partner derivation, and the send and receive gates. */
class NodeRuntimeTest {

    @TempDir Path dir;
    private MutableClock clock;

    @BeforeAll static void start() throws Exception { TestDb.start(); }

    @BeforeEach void setUp() throws Exception {
        TestDb.reset();
        clock = MutableClock.at("2026-11-27T10:00:00Z");
        NodeClock.set(clock);
    }
    @AfterEach void restore() { NodeClock.reset(); RuntimeHolder.clear(); }

    private static void initNode(String nodeId, String role) throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement()) {
            st.executeUpdate("INSERT INTO node_config (node_id, fqdn, network_port, storage_active_path, storage_archive_path, node_role) "
                    + "VALUES ('" + nodeId + "', '" + nodeId + ".test', 8080, '/a', '/b', '" + role + "')");
        }
    }

    private static String scalar(String sql) throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) { return rs.next() ? rs.getString(1) : null; }
    }

    private NodeRuntime runtimeFor(MockRegistry reg, String nodeId, Role role) {
        return new NodeRuntime(reg.client(RegistryClient.Mode.TEST), TestProfiles.set("1"), nodeId, role.name());
    }

    @Test
    void tick_loadsTheRegistry_thenCreatesPartnersAndContracts() throws Exception {
        initNode("df-1", "DF");
        MockRegistry reg = MockRegistry.w1(clock, dir);
        reg.publish();
        NodeRuntime rt = runtimeFor(reg, "df-1", Role.DF);
        rt.tick();
        assertNull(rt.lastProblem());
        assertEquals("3", scalar("SELECT count(*) FROM partners"), "every other node in the registry, and not itself");
        assertEquals("0", scalar("SELECT count(*) FROM partners WHERE node_id = 'df-1'"));
        assertEquals("4", scalar("SELECT count(*) FROM data_contracts WHERE metadata->>'profile_version' = '1'"));
        assertEquals("Active", scalar("SELECT status FROM partners WHERE node_id = 'cm-b'"));
        assertTrue(scalar("SELECT public_key_pem FROM partners WHERE node_id = 'cm-b'").startsWith("-----BEGIN PUBLIC KEY-----"));
    }

    @Test
    void tick_aSuspendedEntry_becomesAnInactivePartner_afterTheNextRefresh_noRestart() throws Exception {
        initNode("df-1", "DF");
        MockRegistry reg = MockRegistry.w1(clock, dir);
        reg.publish();
        NodeRuntime rt = runtimeFor(reg, "df-1", Role.DF);
        rt.tick();
        reg.suspend("cm-b").publish();
        rt.tick();
        assertEquals("Active", scalar("SELECT status FROM partners WHERE node_id = 'cm-b'"), "no refresh is due yet");
        clock.advance(Duration.ofHours(4));                       // past half the validity: a refresh is due
        rt.tick();
        assertEquals("Inactive", scalar("SELECT status FROM partners WHERE node_id = 'cm-b'"));
        assertEquals("0", scalar("SELECT count(*) FROM contract_participants cp JOIN data_contracts d USING (contract_id) "
                + "WHERE cp.node_id = 'df-1' AND cp.status = 'Active' AND d.receiver_node_id = 'cm-b'"));
    }

    @Test
    void tick_aNodeTheRegistryDropsEntirely_becomesInactive() throws Exception {
        initNode("df-1", "DF");
        MockRegistry reg = MockRegistry.w2(clock, dir);
        reg.publish();
        NodeRuntime rt = runtimeFor(reg, "df-1", Role.DF);
        rt.tick();
        assertEquals("Active", scalar("SELECT status FROM partners WHERE node_id = 'cm-c'"));
        reg.removeEntry("cm-c").publish();
        clock.advance(Duration.ofHours(4));
        rt.tick();
        assertEquals("Inactive", scalar("SELECT status FROM partners WHERE node_id = 'cm-c'"));
    }

    /** "A node asserts a role not in the registry": nothing is reconciled. */
    @Test
    void tick_roleThatDisagreesWithTheRegistry_reconcilesNothing() throws Exception {
        initNode("dp-1", "CM");
        MockRegistry reg = MockRegistry.w1(clock, dir);
        reg.publish();
        NodeRuntime rt = runtimeFor(reg, "dp-1", Role.CM);          // dp-1 is a DP in the registry
        rt.tick();
        assertTrue(rt.lastProblem().contains("initialised as CM but the registry lists it as DP"), rt.lastProblem());
        assertEquals("0", scalar("SELECT count(*) FROM partners"));
        assertEquals("0", scalar("SELECT count(*) FROM data_contracts"));
    }

    @Test
    void tick_nodeNotInTheRegistry_reconcilesNothing() throws Exception {
        initNode("ghost", "DF");
        MockRegistry reg = MockRegistry.w1(clock, dir);
        reg.publish();
        NodeRuntime rt = runtimeFor(reg, "ghost", Role.DF);
        rt.tick();
        assertTrue(rt.lastProblem().contains("not in the registry"), rt.lastProblem());
        assertEquals("0", scalar("SELECT count(*) FROM partners"));
    }

    @Test
    void tick_registryUnreachableAtStart_thenRecovers() throws Exception {
        initNode("df-1", "DF");
        MockRegistry reg = MockRegistry.w1(clock, dir);
        reg.publish();
        reg.makeUnreachable();
        NodeRuntime rt = runtimeFor(reg, "df-1", Role.DF);
        rt.tick();
        assertNotNull(rt.lastProblem());
        assertEquals("0", scalar("SELECT count(*) FROM partners"));
        reg.restoreReachable();
        rt.tick();
        assertNull(rt.lastProblem());
        assertEquals("3", scalar("SELECT count(*) FROM partners"));
    }

    @Test
    void tick_expiredSnapshot_failsClosed_andSaysSo() throws Exception {
        initNode("df-1", "DF");
        MockRegistry reg = MockRegistry.w1(clock, dir);
        reg.publish();
        NodeRuntime rt = runtimeFor(reg, "df-1", Role.DF);
        rt.tick();
        reg.makeUnreachable();
        clock.advance(Duration.ofHours(7));
        rt.tick();
        assertTrue(rt.lastProblem().contains("expired"), rt.lastProblem());
        RuntimeHolder.install(rt, "https");
        assertEquals("ERR_CM_NOT_REGISTERED", assertThrows(RegistryException.class, () -> Gates.beforeSend("cm-b")).standardCode());
    }

    // ------------------------------------------------------------------ gates

    private NodeRuntime installed(String nodeId, Role role) throws Exception {
        initNode(nodeId, role.name());
        MockRegistry reg = MockRegistry.w1(clock, dir);
        reg.publish();
        NodeRuntime rt = runtimeFor(reg, nodeId, role);
        rt.tick();
        RuntimeHolder.install(rt, "https");
        return rt;
    }

    @Test
    void gates_withNoRegistryConfigured_everythingIsRefused() {
        RuntimeHolder.clear();
        assertEquals(ErrorCodes.REGISTRY_UNAVAILABLE, assertThrows(RegistryException.class, () -> Gates.beforeSend("cm-b")).code());
        assertEquals(ErrorCodes.REGISTRY_UNAVAILABLE, assertThrows(RegistryException.class, () -> Gates.onReceive("cm-b")).code());
        assertEquals(ErrorCodes.REGISTRY_UNAVAILABLE, assertThrows(RegistryException.class, () -> Gates.inviteeAllowed("dp-1")).code());
    }

    @Test
    void gates_send_followsTheRolePolicy() throws Exception {
        installed("df-1", Role.DF);
        assertEquals("cm-b", Gates.beforeSend("cm-b").nodeId);
        assertEquals("dp-1", Gates.beforeSend("dp-1").nodeId);
        assertEquals("ERR_ROLE_NOT_PERMITTED", assertThrows(RoleException.class, () -> Gates.beforeSend("cm-a")).code());
    }

    @Test
    void gates_receive_judgesTheVerifiedSignerByTheRegistryRole() throws Exception {
        installed("df-1", Role.DF);
        assertEquals("cm-b", Gates.onReceive("cm-b").nodeId, "df-1's own CM may reach it (callback)");
        assertEquals("dp-1", Gates.onReceive("dp-1").nodeId, "a declared processor may reach it");
        assertEquals("ERR_ROLE_NOT_PERMITTED", assertThrows(RoleException.class, () -> Gates.onReceive("cm-a")).code());
        assertEquals("ERR_CM_NOT_REGISTERED", assertThrows(RegistryException.class, () -> Gates.onReceive("ghost")).standardCode());
    }

    @Test
    void gates_invitee_mustBeANonCmRegistryNode() throws Exception {
        installed("df-1", Role.DF);
        Gates.inviteeAllowed("dp-1");
        assertEquals("ERR_ROLE_NOT_PERMITTED", assertThrows(RoleException.class, () -> Gates.inviteeAllowed("cm-b")).code());
        assertEquals("ERR_CM_NOT_REGISTERED", assertThrows(RegistryException.class, () -> Gates.inviteeAllowed("ghost")).standardCode());
    }

    @Test
    void peerBaseUrl_usesTheConfiguredScheme_overTheRegistryHost() {
        RuntimeHolder.install(null, "https");
        assertEquals("https://node.cm-a.example.test", RuntimeHolder.peerBaseUrl("node.cm-a.example.test"));
        RuntimeHolder.install(null, "http");
        assertEquals("http://node.cm-a.example.test:8080", RuntimeHolder.peerBaseUrl("node.cm-a.example.test:8080"));
    }

    // ------------------------------------------------------------------ trust root and configuration

    @Test
    void trustRoot_fromAJwksFile_verifiesTheRegistrysSnapshots() throws Exception {
        MockRegistry reg = MockRegistry.w1(clock, dir);
        reg.publish();
        Path f = dir.resolve("trust-root.json");
        Files.writeString(f, reg.trustRootJwks().toString());
        RegistryClient c = new RegistryClient(TrustRoot.load(f), reg.source(), RegistryClient.Mode.TEST);
        assertTrue(c.refresh().accepted);
        MockRegistry other = MockRegistry.w1(clock, dir);
        other.publish();
        assertFalse(new RegistryClient(TrustRoot.load(f), other.source(), RegistryClient.Mode.TEST).refresh().accepted, "a different operator's signer is not trusted");
    }

    @Test
    void trustRoot_withoutKeys_isRefused() {
        assertThrows(ArtefactException.class, () -> TrustRoot.from(new com.fasterxml.jackson.databind.ObjectMapper().readTree("{\"keys\":[]}")));
    }

    @Test
    void config_isNullUntilRegistryTrustRootAndProfileAreAllSet() {
        assertNull(NodeRuntimeConfig.fromEnv(Map.of()));
        assertNull(NodeRuntimeConfig.fromEnv(Map.of("TSI_DX_NODE_REGISTRY_FILE", "/r", "TSI_DX_NODE_MODE", "test")));
    }

    @Test
    void config_modeIsRequired_andHttpIsTestOnly() {
        Map<String, String> base = Map.of("TSI_DX_NODE_REGISTRY_FILE", "/r", "TSI_DX_NODE_REGISTRY_TRUST_ROOT", "/t", "TSI_DX_NODE_PROFILE_DIR", "/p");
        assertThrows(IllegalStateException.class, () -> NodeRuntimeConfig.fromEnv(base), "no mode, no default");
        Map<String, String> test = new java.util.HashMap<>(base); test.put("TSI_DX_NODE_MODE", "test");
        NodeRuntimeConfig c = NodeRuntimeConfig.fromEnv(test);
        assertEquals(RegistryClient.Mode.TEST, c.mode);
        assertEquals("https", c.peerScheme);
        assertEquals(60, c.pollSeconds);
        test.put("TSI_DX_NODE_PEER_SCHEME", "http");
        assertEquals("http", NodeRuntimeConfig.fromEnv(test).peerScheme);
        Map<String, String> prod = new java.util.HashMap<>(base); prod.put("TSI_DX_NODE_MODE", "production"); prod.put("TSI_DX_NODE_PEER_SCHEME", "http");
        assertThrows(IllegalStateException.class, () -> NodeRuntimeConfig.fromEnv(prod), "http between peers only in test mode");
        prod.put("TSI_DX_NODE_MODE", "staging"); prod.remove("TSI_DX_NODE_PEER_SCHEME");
        assertThrows(IllegalStateException.class, () -> NodeRuntimeConfig.fromEnv(prod));
    }
}
