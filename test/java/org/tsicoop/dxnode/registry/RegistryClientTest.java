package org.tsicoop.dxnode.registry;

import org.tsicoop.dxnode.protocol.ErrorCodes;
import org.tsicoop.dxnode.dpdp.DpdpNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.tsicoop.dxnode.framework.NodeClock;
import org.tsicoop.dxnode.testsupport.MockRegistry;
import org.tsicoop.dxnode.testsupport.MutableClock;

import java.nio.file.Path;
import java.time.Duration;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;

/** Spec group UT-REG: the registry client (C1) against the mock registry. No network, no sleeping. */
class RegistryClientTest {

    @TempDir Path dir;
    private MutableClock clock;

    @BeforeEach void setUp() {
        clock = MutableClock.at("2026-11-27T10:00:00Z");
        NodeClock.set(clock);
    }
    @AfterEach void restore() { NodeClock.reset(); }

    private MockRegistry w1() { return MockRegistry.w1(clock, dir); }

    private RegistryClient loaded(MockRegistry reg) {
        reg.publish();
        RegistryClient c = reg.client(RegistryClient.Mode.TEST);
        assertTrue(c.refresh().accepted);
        return c;
    }

    private static RegistryException refused(RegistryClient c, String nodeId) {
        return assertThrows(RegistryException.class, () -> c.requireRoutable(nodeId));
    }

    private static void assertRefreshRefused(RegistryClient c, String reason) {
        RegistryClient.RefreshEvent e = c.refresh();
        assertFalse(e.accepted, "refresh should be refused");
        assertEquals(reason, e.reason, e.detail);
    }

    // ----------------------------------------------------------------- UT-REG-01 to 09

    /** UT-REG-01 */
    @Test
    void registry_validSnapshot_isAccepted_andNodesAreVisible() throws Exception {
        RegistryClient c = loaded(w1());
        assertEquals(4, c.snapshot().nodes().size());
        RegistryNode df = c.requireRoutable("df-1");
        assertEquals(org.tsicoop.dxnode.role.Role.DF, DpdpNode.of(df).role);
        assertEquals(MockRegistry.CM_B, DpdpNode.of(df).intermediaryCmId);
        assertEquals("dp-1", DpdpNode.of(df).declaredProcessors.get(0));
        assertEquals("EC", df.transportPublicKey.get("kty").asText());
        assertEquals("test-df-1-1", df.artefactJwks.get("keys").get(0).get("kid").asText());
        assertEquals("1", df.profileVersions.get(0));
    }

    /** UT-REG-02 */
    @Test
    void registry_badSignature_isRefused_andPreviousSnapshotStaysInUse() throws Exception {
        MockRegistry reg = w1();
        RegistryClient c = loaded(reg);
        reg.publishBadSignature();
        assertRefreshRefused(c, RegistryException.SNAPSHOT_SIGNATURE);
        assertEquals(1, c.snapshot().seq);
        assertNotNull(c.requireRoutable("cm-a"));
    }

    /** UT-REG-03 */
    @Test
    void registry_wrongSigner_isRefused_withAReasonCode() throws Exception {
        MockRegistry reg = w1();
        RegistryClient c = loaded(reg);
        reg.publishWrongSigner();
        assertRefreshRefused(c, RegistryException.SNAPSHOT_SIGNATURE);
        assertEquals(RegistryException.SNAPSHOT_SIGNATURE, c.events().get(c.events().size() - 1).reason);
        assertEquals(1, c.snapshot().seq);
    }

    /** UT-REG-04 */
    @Test
    void registry_expiredSnapshotWithNoReplacement_failsClosed() throws Exception {
        RegistryClient c = loaded(w1());
        clock.advance(Duration.ofHours(7));
        RegistryException e = assertThrows(RegistryException.class, () -> c.requireRoutable("cm-a"));
        assertEquals(ErrorCodes.REGISTRY_EXPIRED, e.code());
        assertEquals("ERR_CM_NOT_REGISTERED", e.standardCode());
    }

    @Test
    void registry_neverLoaded_failsClosed() {
        RegistryClient c = w1().client(RegistryClient.Mode.TEST);
        RegistryException e = assertThrows(RegistryException.class, () -> c.requireRoutable("cm-a"));
        assertEquals(ErrorCodes.REGISTRY_UNAVAILABLE, e.code());
    }

    /** UT-REG-05 */
    @Test
    void registry_lastGoodSnapshot_isKeptUntilValidUntil_thenFails() throws Exception {
        MockRegistry reg = w1();
        RegistryClient c = loaded(reg);
        reg.makeUnreachable();
        clock.advance(Duration.ofHours(5));
        assertRefreshRefused(c, RegistryException.SOURCE_UNREACHABLE);
        assertNotNull(c.requireRoutable("cm-a"), "still inside valid_until");
        clock.advance(Duration.ofHours(2));
        assertEquals(ErrorCodes.REGISTRY_EXPIRED, refused(c, "cm-a").code());
    }

    /** UT-REG-06 */
    @Test
    void registry_olderOrEqualSequence_isRefused() throws Exception {
        MockRegistry reg = w1();
        RegistryClient c = loaded(reg);            // seq 1
        reg.publish();                              // seq 2
        assertTrue(c.refresh().accepted);
        reg.publishOutOfOrderSequence();            // seq 1 again
        assertRefreshRefused(c, RegistryException.SNAPSHOT_STALE);
        assertEquals(2, c.snapshot().seq);
        assertRefreshRefused(c, RegistryException.SNAPSHOT_STALE);   // re-reading seq 2 is also refused: not greater
    }

    /** UT-REG-07 (DIR-005) */
    @Test
    void registry_suspendedEntry_blocksNextCall_afterRefresh_noRestart() throws Exception {
        MockRegistry reg = w1();
        RegistryClient c = loaded(reg);
        assertNotNull(c.requireRoutable("cm-a"));
        reg.suspend("cm-a").publish();
        assertNotNull(c.requireRoutable("cm-a"), "a status change is seen only after the next refresh");
        assertTrue(c.refresh().accepted);
        RegistryException e = refused(c, "cm-a");
        assertEquals(ErrorCodes.CM_SUSPENDED, e.code());
        assertEquals("ERR_CM_NOT_REGISTERED", e.standardCode());
    }

    /** UT-REG-08 */
    @Test
    void registry_revokedEntry_blocksNextCall() throws Exception {
        MockRegistry reg = w1();
        RegistryClient c = loaded(reg);
        reg.revoke("cm-b").publish();
        c.refresh();
        assertEquals("ERR_CM_NOT_REGISTERED", refused(c, "cm-b").standardCode());
    }

    /** UT-REG-09 */
    @Test
    void registry_absentNode_isRefused_ERR_CM_NOT_REGISTERED() throws Exception {
        RegistryClient c = loaded(w1());
        RegistryException e = refused(c, "no-such-node");
        assertEquals(ErrorCodes.UNKNOWN_CM, e.code());
        assertEquals("ERR_CM_NOT_REGISTERED", e.standardCode());
    }

    /** UT-REG-10 (CON-005): routing a RETIRED CM to its successor waits for spec decision D8. */
    @Disabled("NOT-COVERED-YET: address-level successor routing is deferred (spec decision D8)")
    @Test
    void registry_retiredCm_routesToSuccessor() { }

    @Test
    void registry_retiredCm_isNotRoutedYet_andIsRefused() throws Exception {
        RegistryClient c = loaded(MockRegistry.w4(clock, dir));
        assertEquals("ERR_CM_NOT_REGISTERED", refused(c, "cm-a").standardCode());
        assertNotNull(c.requireRoutable("cm-c"));
    }

    @Test
    void registry_retiringCm_isStillServed() throws Exception {
        MockRegistry reg = w1();
        reg.retiring("cm-a");
        assertNotNull(loaded(reg).requireRoutable("cm-a"));
    }

    // ----------------------------------------------------------------- UT-REG-11 to 15

    /** UT-REG-11 */
    @Test
    void registry_malformedSnapshot_isRefused_withoutCrash_andPreviousKept() throws Exception {
        MockRegistry reg = w1();
        RegistryClient c = loaded(reg);
        reg.publishMalformed();
        assertRefreshRefused(c, RegistryException.SNAPSHOT_INVALID);
        reg.writeGarbage();
        assertRefreshRefused(c, RegistryException.SNAPSHOT_SIGNATURE);
        assertEquals(1, c.snapshot().seq);
    }

    /** UT-REG-12 */
    @Test
    void registry_nodeMissingRequiredField_isRefusedAsAWhole() throws Exception {
        for (String field : new String[]{"role", "transport_public_key", "artefact_jwks", "profile_versions", "fqdn", "status"}) {
            MockRegistry reg = w1();
            RegistryClient c = reg.client(RegistryClient.Mode.TEST);
            reg.publishWith(p -> ((ObjectNode) p.get("nodes").get(3)).remove(field));
            assertRefreshRefused(c, RegistryException.SNAPSHOT_INVALID);
        }
    }

    /** UT-REG-13 */
    @Test
    void registry_unreachable_keepsLastGood_andRecordsAFailureEvent() throws Exception {
        MockRegistry reg = w1();
        RegistryClient c = loaded(reg);
        reg.makeUnreachable();
        assertRefreshRefused(c, RegistryException.SOURCE_UNREACHABLE);
        assertFalse(c.events().get(c.events().size() - 1).accepted);
        reg.restoreReachable();
        reg.publish();
        assertTrue(c.refresh().accepted);
    }

    /** UT-REG-14: the phase 1 source is a file, read by FileSnapshotSource. */
    @Test
    void registry_staticFileSource_givesTheSameResultAsInMemory() throws Exception {
        MockRegistry reg = w1();
        reg.publish();
        RegistryClient c = new RegistryClient(reg.trustRoot(), new FileSnapshotSource(reg.file()), RegistryClient.Mode.TEST);
        assertTrue(c.refresh().accepted);
        assertEquals(4, c.snapshot().nodes().size());
    }

    /** UT-REG-15 / C1.5: only the configured trust root is accepted. */
    @Test
    void registry_onlyTheConfiguredTrustRootIsAccepted() throws Exception {
        MockRegistry operatorA = w1(), operatorB = w1();
        operatorB.publish();
        RegistryClient c = new RegistryClient(operatorA.trustRoot(), operatorB.source(), RegistryClient.Mode.TEST);
        assertRefreshRefused(c, RegistryException.SNAPSHOT_SIGNATURE);
        operatorA.publish();
        RegistryClient d = new RegistryClient(operatorA.trustRoot(), operatorA.source(), RegistryClient.Mode.TEST);
        assertTrue(d.refresh().accepted);
    }

    @Test
    void registry_es256Signer_isAccepted() throws Exception {
        MockRegistry reg = new MockRegistry(clock, dir, org.tsicoop.dxnode.artefact.Jws.ES256)
                .cm("cm-a", MockRegistry.CM_A, "a.example.in").dp("dp-1");
        assertNotNull(loaded(reg).requireRoutable("cm-a"));
    }

    // ----------------------------------------------------------------- environment (rule 5), both directions

    @Test
    void registry_testNodeRefusesProductionSnapshot() throws Exception {
        MockRegistry reg = w1().environment("production");
        reg.publish();
        assertRefreshRefused(reg.client(RegistryClient.Mode.TEST), RegistryException.SNAPSHOT_ENVIRONMENT);
    }

    @Test
    void registry_productionNodeRefusesTestSnapshot() throws Exception {
        MockRegistry reg = w1();
        reg.publish();
        assertRefreshRefused(reg.client(RegistryClient.Mode.PRODUCTION), RegistryException.SNAPSHOT_ENVIRONMENT);
    }

    // ----------------------------------------------------------------- synthetic keys (D9, UT-AUD-02)

    @Test
    void registry_testKeyIdsWithTestEnvironment_areAccepted() throws Exception {
        MockRegistry reg = w1();
        reg.publish();
        assertTrue(reg.client(RegistryClient.Mode.TEST).refresh().accepted);
    }

    @Test
    void registry_productionSnapshotWithRealKeyIds_isAccepted() throws Exception {
        MockRegistry reg = w1().environment("production");
        reg.publish();
        assertTrue(reg.client(RegistryClient.Mode.PRODUCTION).refresh().accepted);
    }

    @Test
    void registry_testKeyIdInProductionSnapshot_isRefused() throws Exception {
        MockRegistry reg = w1().environment("production");
        reg.publishWith(p -> ((com.fasterxml.jackson.databind.node.ObjectNode) p.get("nodes").get(0).get("artefact_jwks").get("keys").get(0)).put("kid", "test-leaked-1"));
        assertRefreshRefused(reg.client(RegistryClient.Mode.PRODUCTION), RegistryException.SNAPSHOT_INVALID);
    }

    @Test
    void registry_realKeyIdInTestSnapshot_isRefused() throws Exception {
        MockRegistry reg = w1();
        reg.publishWith(p -> ((com.fasterxml.jackson.databind.node.ObjectNode) p.get("nodes").get(0).get("artefact_jwks").get("keys").get(0)).put("kid", "cm-a-2026"));
        assertRefreshRefused(reg.client(RegistryClient.Mode.TEST), RegistryException.SNAPSHOT_INVALID);
    }

    // ----------------------------------------------------------------- validity rules (rule 3)

    @Test
    void registry_validityOver24Hours_isRefused() throws Exception {
        MockRegistry reg = w1().validity(Duration.ofHours(25));
        reg.publish();
        assertRefreshRefused(reg.client(RegistryClient.Mode.TEST), RegistryException.SNAPSHOT_INVALID);
        MockRegistry exact = w1().validity(Duration.ofHours(24));
        exact.publish();
        assertTrue(exact.client(RegistryClient.Mode.TEST).refresh().accepted, "exactly 24 h is allowed");
    }

    @Test
    void registry_issuedInTheFuture_isRefused() throws Exception {
        MockRegistry reg = w1();
        reg.publishWith(p -> p.put("iat", clock.instant().getEpochSecond() + 60).put("valid_until", clock.instant().getEpochSecond() + 3600));
        assertRefreshRefused(reg.client(RegistryClient.Mode.TEST), RegistryException.SNAPSHOT_EXPIRED);
    }

    @Test
    void registry_publishedAlreadyExpired_isRefused() throws Exception {
        MockRegistry reg = w1();
        reg.publishExpired();
        assertRefreshRefused(reg.client(RegistryClient.Mode.TEST), RegistryException.SNAPSHOT_EXPIRED);
    }

    @Test
    void registry_refreshIsDueAfterHalfTheValidity() throws Exception {
        RegistryClient c = loaded(w1());
        assertFalse(c.refreshDue());
        clock.advance(Duration.ofHours(3));
        assertTrue(c.refreshDue());
    }

    // ----------------------------------------------------------------- rules 6 to 10, one test each

    private void assertInvalid(Consumer<ObjectNode> mutate) {
        MockRegistry reg = w1();
        reg.publishWith(mutate);
        assertRefreshRefused(reg.client(RegistryClient.Mode.TEST), RegistryException.SNAPSHOT_INVALID);
    }

    private static ObjectNode node(ObjectNode p, int i) { return (ObjectNode) p.get("nodes").get(i); }

    /** Rule 6 */
    @Test
    void registry_duplicateNodeId_orCmId_orDomain_isRefused() {
        assertInvalid(p -> node(p, 3).put("node_id", "cm-a"));
        assertInvalid(p -> { node(p, 1).put("cm_id", MockRegistry.CM_A); ((ObjectNode) p.get("entries").get(1)).put("cm_id", MockRegistry.CM_A); });
        assertInvalid(p -> { node(p, 1).put("domain", "nidhicm.example.in"); ((ObjectNode) p.get("entries").get(1)).put("domain", "nidhicm.example.in"); });
    }

    /** Rule 7 */
    @Test
    void registry_roleSpecificFields_areEnforced() {
        assertInvalid(p -> node(p, 0).remove("cm_id"));                         // CM without cm_id
        assertInvalid(p -> node(p, 0).remove("domain"));                        // CM without domain
        assertInvalid(p -> node(p, 3).put("cm_id", "X"));                       // DP carrying a CM field
        assertInvalid(p -> node(p, 3).put("intermediary_cm_id", MockRegistry.CM_B));   // DP carrying a DF field
        assertInvalid(p -> node(p, 0).putArray("declared_processors"));         // CM carrying a DF field
    }

    /** Spec decision D6: intermediary_cm_id is required on every DF. */
    @Test
    void registry_dfWithoutIntermediary_isRefused() {
        assertInvalid(p -> node(p, 2).remove("intermediary_cm_id"));
    }

    /** Rule 8 */
    @Test
    void registry_referencesMustResolve() {
        assertInvalid(p -> node(p, 2).put("intermediary_cm_id", "IN-DPB-CM-9999"));
        assertInvalid(p -> node(p, 2).putArray("declared_processors").add("cm-a"));            // names a CM, not a DP
        assertInvalid(p -> node(p, 2).putArray("declared_processors").add("ghost"));
        assertInvalid(p -> { node(p, 0).put("status", "SUSPENDED").put("successor_cm_id", "IN-DPB-CM-9999"); });
    }

    /** Rule 9 */
    @Test
    void registry_successorOnActive_orRetiredWithoutJwksUri_isRefused() {
        assertInvalid(p -> { node(p, 0).put("successor_cm_id", MockRegistry.CM_B); ((ObjectNode) p.get("entries").get(0)).put("successor_cm_id", MockRegistry.CM_B); });
        MockRegistry reg = MockRegistry.w4(clock, dir);
        reg.publishWith(p -> node(p, 0).remove("jwks_uri"));
        assertRefreshRefused(reg.client(RegistryClient.Mode.TEST), RegistryException.SNAPSHOT_INVALID);
    }

    /** Rule 10 */
    @Test
    void registry_everyCmNeedsAMatchingEntriesItem() {
        assertInvalid(p -> ((com.fasterxml.jackson.databind.node.ArrayNode) p.get("entries")).removeAll());
        assertInvalid(p -> ((ObjectNode) p.get("entries").get(0)).put("domain", "other.example.in"));
        assertInvalid(p -> ((ObjectNode) p.get("entries").get(0)).put("status", "SUSPENDED"));
    }

    @Test
    void registry_unknownNodeField_isRefused() {
        assertInvalid(p -> node(p, 3).put("endpoint", "http://x"));
    }

    /** UT-KEY-01 (registry side): the transport key must be EC P-256; an Ed25519 transport key is refused. */
    @Test
    void registry_transportKeyThatIsNotP256_isRefused() {
        assertInvalid(p -> node(p, 3).set("transport_public_key", node(p, 3).get("artefact_jwks").get("keys").get(0)));
    }

    /** Rule 11: a snapshot is never partly trusted. */
    @Test
    void registry_oneBadNode_refusesTheWholeSnapshot() throws Exception {
        MockRegistry reg = w1();
        RegistryClient c = loaded(reg);
        reg.publishWith(p -> node(p, 3).remove("role"));
        assertRefreshRefused(c, RegistryException.SNAPSHOT_INVALID);
        assertEquals(1, c.snapshot().seq);
        assertEquals(4, c.snapshot().nodes().size());
    }

    // ----------------------------------------------------------------- worlds

    @Test
    void worlds_w2_w3_w5_haveTheDocumentedShape() throws Exception {
        assertEquals(5, loaded(MockRegistry.w2(clock, dir)).snapshot().nodes().size());
        RegistryClient w3 = loaded(MockRegistry.w3(clock, dir));
        assertEquals("ERR_CM_NOT_REGISTERED", refused(w3, "cm-a").standardCode());
        RegistryClient w5 = loaded(MockRegistry.w5(clock, dir));
        assertEquals(org.tsicoop.dxnode.role.Role.DP, DpdpNode.of(w5.requireRoutable("x-1")).role, "the registry role is DP whatever a client claims");
    }
}
