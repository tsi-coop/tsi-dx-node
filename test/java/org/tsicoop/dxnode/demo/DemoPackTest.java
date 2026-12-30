package org.tsicoop.dxnode.demo;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.app.Packs;
import org.tsicoop.dxnode.artefact.ArtefactKeyStore;
import org.tsicoop.dxnode.artefact.KeyResolver;
import org.tsicoop.dxnode.dpdp.DpdpPack;
import org.tsicoop.dxnode.protocol.Protocol;
import org.tsicoop.dxnode.protocol.StoredProtocol;
import org.tsicoop.dxnode.registry.RegistryException;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.registry.RegistrySnapshot;
import org.tsicoop.dxnode.registry.SnapshotVerifier;
import org.tsicoop.dxnode.testsupport.TestDb;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** The demo pack and the choice of protocol (plan 10). Every test leaves the DPDP pack installed, as others expect. */
class DemoPackTest {

    private static final ObjectMapper M = new ObjectMapper();

    @AfterEach
    void restore() { Protocol.install(new DpdpPack()); }

    @Test
    void unsetMeansDemoAndUnknownValuesAreRefused() {
        assertEquals("demo", Packs.select(Map.of()).id());
        assertEquals("dpdp", Packs.select(Map.of("TSI_DX_NODE_PROTOCOL", "dpdp")).id());
        assertEquals("demo", Packs.select(Map.of("TSI_DX_NODE_PROTOCOL_VERSION", "1.0")).id());
        assertThrows(IllegalStateException.class, () -> Packs.select(Map.of("TSI_DX_NODE_PROTOCOL", "tprm")));
        assertThrows(IllegalStateException.class, () -> Packs.select(Map.of("TSI_DX_NODE_PROTOCOL_VERSION", "2.0")));
    }

    @Test
    void theOneRoleNeedNotBeGiven() {
        DemoPack demo = new DemoPack();
        assertEquals("PARTNER", demo.parseRole(null));
        assertEquals("PARTNER", demo.parseRole("PARTNER"));
        assertThrows(IllegalArgumentException.class, () -> demo.parseRole("DF"));
    }

    /** DEMO-011, in both directions, and the demo registry's shape. */
    @Test
    void theDemoAndDpdpRegistriesAreNotInterchangeable() throws Exception {
        ArtefactKeyStore signer = new ArtefactKeyStore();
        signer.generate("EdDSA", "demo-signer");
        signer.generate("EdDSA", "test-node");
        KeyResolver root = signer;

        Protocol.install(new DemoPack());
        ObjectNode payload = payload();
        String demoRegistry = signer.sign("demo-signer", "demo-registry+jwt", payload);
        RegistrySnapshot snapshot = new SnapshotVerifier(root).verify(demoRegistry, null, "test");
        RegistryNode node = snapshot.nodes().iterator().next();
        assertEquals(Set.of("PARTNER"), node.roles);

        ObjectNode withRole = payload();
        ((ObjectNode) withRole.get("nodes").get(0)).put("role", "PARTNER");
        String unknownField = signer.sign("demo-signer", "demo-registry+jwt", withRole);
        assertThrows(RegistryException.class, () -> new SnapshotVerifier(root).verify(unknownField, null, "test"));

        String dpdpTyped = signer.sign("demo-signer", "dpdp-registry+jwt", payload());
        assertThrows(RegistryException.class, () -> new SnapshotVerifier(root).verify(dpdpTyped, null, "test"));
        Protocol.install(new DpdpPack());
        assertThrows(RegistryException.class, () -> new SnapshotVerifier(root).verify(demoRegistry, null, "test"));
    }

    /** NODE-021: stored at first setup, unchangeable in the database, and a different setting is refused. */
    @Test
    void theStoredProtocolCannotChange() throws Exception {
        TestDb.start();
        TestDb.reset();
        StoredProtocol.verify();   // before first setup
        exec("INSERT INTO node_config (node_id, fqdn, network_port, storage_active_path, storage_archive_path, node_role, protocol) "
                + "VALUES ('n', 'n.test', 8443, '/a', '/b', 'PARTNER', 'demo')");
        assertThrows(SQLException.class, () -> exec("UPDATE node_config SET protocol = 'dpdp'"));
        assertThrows(IllegalStateException.class, StoredProtocol::verify);   // the DPDP pack is installed
        Protocol.install(new DemoPack());
        StoredProtocol.verify();
        TestDb.reset();
    }

    private static ObjectNode payload() throws Exception {
        ArtefactKeyStore keys = new ArtefactKeyStore();
        keys.generate("ES256", "transport");
        keys.generate("EdDSA", "test-artefact");
        ObjectNode p = M.createObjectNode().put("iss", "https://registry.demo.invalid").put("iat", Instant.now().getEpochSecond() - 5)
                .put("valid_until", Instant.now().getEpochSecond() + 600).put("seq", 1).put("environment", "test");
        ObjectNode n = p.putArray("nodes").addObject().put("node_id", "A").put("fqdn", "a.test").put("status", "ACTIVE");
        ObjectNode transport = (ObjectNode) keys.publishedJwks().get("keys").get(0).deepCopy();
        ObjectNode artefact = (ObjectNode) keys.publishedJwks().get("keys").get(1).deepCopy();
        if (!"EC".equals(transport.get("kty").asText())) { ObjectNode swap = transport; transport = artefact; artefact = swap; }
        n.set("transport_public_key", transport);
        n.putObject("artefact_jwks").putArray("keys").add(artefact);
        n.putArray("profile_versions").add("1");
        return p;
    }

    private static void exec(String sql) throws SQLException {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement()) { st.execute(sql); }
    }
}
