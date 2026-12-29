package org.tsicoop.dxnode.devtools;

import org.tsicoop.dxnode.dpdp.DpdpNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.tsicoop.dxnode.profile.ProfileSet;
import org.tsicoop.dxnode.registry.FileSnapshotSource;
import org.tsicoop.dxnode.registry.RegistryClient;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.runtime.NodeRuntime;
import org.tsicoop.dxnode.runtime.TrustRoot;
import org.tsicoop.dxnode.testsupport.Pem;
import org.tsicoop.dxnode.testsupport.TestDb;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.*;

/** The example-script helper produces files a node accepts: a verified registry, a trust root and a loadable profile. */
class DevRegistryToolTest {

    @TempDir Path dir;

    @BeforeAll static void start() throws Exception { TestDb.start(); }
    @BeforeEach void clean() throws Exception { TestDb.reset(); }

    private static Path publicKeyFile(Path dir, String name, KeyPair kp) throws Exception {
        Path f = dir.resolve(name);
        Files.writeString(f, Pem.publicKey(kp.getPublic()));
        return f;
    }

    @Test
    void tool_writesFilesANodeAccepts_andListsTheRealIdentityKeys() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair a = g.generateKeyPair(), b = g.generateKeyPair();
        Path out = dir.resolve("out");
        DevRegistryTool.write(out, "NODE-A", "node-a-server-1:8443", publicKeyFile(dir, "a.pem", a), "NODE-B", "node-b-server-1:8443", publicKeyFile(dir, "b.pem", b));

        RegistryClient c = new RegistryClient(TrustRoot.load(out.resolve("trust-root.json")), new FileSnapshotSource(out.resolve("registry.jws")), RegistryClient.Mode.TEST);
        assertTrue(c.refresh().accepted, c.events().get(0).detail);
        RegistryNode nodeA = c.requireRoutable("NODE-A");
        assertEquals(org.tsicoop.dxnode.role.Role.DF, DpdpNode.of(nodeA).role);
        assertEquals("node-a-server-1:8443", nodeA.fqdn);
        assertEquals(org.tsicoop.dxnode.role.Role.DP, DpdpNode.of(c.requireRoutable("NODE-B")).role);
        assertEquals(a.getPublic(), org.tsicoop.dxnode.artefact.Jwk.fromJwk(nodeA.transportPublicKey), "the registry lists the node's real key");

        // and a node started with these files reconciles: its peer becomes an Active partner
        try (Connection cn = TestDb.connection(); Statement st = cn.createStatement()) {
            st.executeUpdate("INSERT INTO node_config (node_id, fqdn, network_port, storage_active_path, storage_archive_path, node_role) "
                    + "VALUES ('NODE-A', 'node-a-server-1', 8443, '/a', '/b', 'DF')");
        }
        NodeRuntime rt = new NodeRuntime(c, ProfileSet.load(out.resolve("profile")), "NODE-A", org.tsicoop.dxnode.role.Role.DF.name());
        rt.tick();
        assertNull(rt.lastProblem());
        try (Connection cn = TestDb.connection(); Statement st = cn.createStatement();
             ResultSet rs = st.executeQuery("SELECT status FROM partners WHERE node_id = 'NODE-B'")) {
            assertTrue(rs.next());
            assertEquals("Active", rs.getString(1));
        }
    }

    /** A running node pins the trust root it loaded at start, so a re-issued registry must verify against it. */
    @Test
    void tool_reissuedSnapshot_isAcceptedByARunningNode() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        Path a = publicKeyFile(dir, "a.pem", g.generateKeyPair()), b = publicKeyFile(dir, "b.pem", g.generateKeyPair());
        Path out = dir.resolve("out");
        DevRegistryTool.write(out, "NODE-A", "a:8443", a, "NODE-B", "b:8443", b);
        RegistryClient c = new RegistryClient(TrustRoot.load(out.resolve("trust-root.json")), new FileSnapshotSource(out.resolve("registry.jws")), RegistryClient.Mode.TEST);
        assertTrue(c.refresh().accepted);

        Thread.sleep(1100);   // the sequence number is the time in seconds
        DevRegistryTool.write(out, "NODE-A", "a:8443", a, "NODE-B", "b:8443", b, "NODE-B");
        assertTrue(c.refresh().accepted, c.events().get(c.events().size() - 1).detail);
        assertThrows(Exception.class, () -> c.requireRoutable("NODE-B"), "the suspended node is no longer routable");
        try (var files = Files.list(out)) {
            assertTrue(files.noneMatch(f -> f.getFileName().toString().contains("signer")), "the private key stays outside the mounted folder");
        }
    }

    @Test
    void tool_refusesAFileThatIsNotACertificateOrPublicKey() throws Exception {
        Path junk = dir.resolve("junk.pem");
        Files.writeString(junk, "not a key");
        assertThrows(Exception.class, () -> DevRegistryTool.publicKey(junk));
    }
}
