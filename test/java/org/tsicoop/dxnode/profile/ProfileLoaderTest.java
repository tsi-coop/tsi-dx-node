package org.tsicoop.dxnode.profile;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.tsicoop.dxnode.role.Role;
import org.tsicoop.dxnode.testsupport.TestProfiles;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Spec UT-PRO-01 and UT-PRO-02: profile parsing and deterministic contract ids. */
class ProfileLoaderTest {

    @TempDir Path dir;

    private static void refused(String json, String reasonContains) {
        ProfileException e = assertThrows(ProfileException.class, () -> ProfilePack.parse(json, "1", Role.CM.name()));
        assertTrue(e.getMessage().contains(reasonContains), e.getMessage());
    }

    /** UT-PRO-01 */
    @Test
    void profile_validPack_loads() throws Exception {
        ProfilePack p = ProfilePack.parse(TestProfiles.cmPack("1"), "1", Role.CM.name());
        assertEquals(2, p.services().size());
        Service s = p.services().get(0);
        assertEquals("relay.consent.decision", s.id);
        assertEquals(Service.Lane.SYNC, s.lane);
        assertEquals(Relationship.ANY_REGISTERED_CM, s.relationship);
        assertEquals(10000, s.timeoutMs);
        assertNotNull(s.responseSchema);
        assertEquals(5, p.services().get(1).retry.get("attempts").asInt());
    }

    /** Ordering is NONE only: the loader refuses PER_PARTNER and anything else until the node can enforce an order. */
    @Test
    void profile_ordering_isNoneOnly() throws Exception {
        ProfilePack.parse(TestProfiles.cmPack("1"), "1", Role.CM.name());
        for (String bad : new String[] {"PER_PARTNER", "STRICT"})
            refused(TestProfiles.cmPack("1").replace("\"ordering\":\"NONE\"", "\"ordering\":\"" + bad + "\""), "ordering must be one of");
    }

    /** The idempotency key is one of three values; the loader refuses any other, including the message id. */
    @Test
    void profile_idempotencyKey_isAClosedSet() throws Exception {
        for (String ok : new String[] {"request_id", "erasure_request_id", "artefact_digest"})
            ProfilePack.parse(TestProfiles.cmPack("1").replace("\"idempotency_key\":\"request_id\"", "\"idempotency_key\":\"" + ok + "\""), "1", Role.CM.name());
        refused(TestProfiles.cmPack("1").replace("\"idempotency_key\":\"request_id\"", "\"idempotency_key\":\"\""), "idempotency_key");
        for (String bad : new String[] {"message_id", "body.request_id"})
            refused(TestProfiles.cmPack("1").replace("\"idempotency_key\":\"request_id\"", "\"idempotency_key\":\"" + bad + "\""), "idempotency_key must be one of");
    }

    /** UT-PRO-01: a missing required field refuses the pack. */
    @Test
    void profile_missingOrBrokenFields_areRefused() throws Exception {
        refused("{\"role\":\"CM\",\"services\":[]}", "profile_version");
        refused("{\"profile_version\":\"1\",\"services\":[]}", "role");
        refused("{\"profile_version\":\"1\",\"role\":\"CM\"}", "services");
        refused("not json", "not JSON");
        refused("{\"profile_version\":\"1\",\"role\":\"CM\",\"services\":[],\"extra\":1}", "Unknown profile field");
        String ok = TestProfiles.cmPack("1");
        refused(ok.replace("\"lane\":\"sync\"", "\"lane\":\"push\""), "lane must be");
        refused(ok.replace("any registered CM", "anyone"), "Unknown relationship rule");
        refused(ok.replace("\"timeout_ms\":10000", "\"timeout_ms\":0"), "positive timeout_ms");
        com.fasterxml.jackson.databind.node.ObjectNode tree = (com.fasterxml.jackson.databind.node.ObjectNode) new com.fasterxml.jackson.databind.ObjectMapper().readTree(ok);
        ((com.fasterxml.jackson.databind.node.ObjectNode) tree.get("services").get(0)).remove("response_schema");
        refused(tree.toString(), "response_schema");
        refused(ok.replace("\"ordering\":\"NONE\"", "\"order\":\"NONE\""), "Unknown service field");
    }

    @Test
    void profile_ruleMustFitTheRoles_andCallerRoleMustMatchTheRule() {
        String ok = TestProfiles.cmPack("1");
        refused(ok.replace("any registered CM", "caller in owner.declared_processors"), "is for services owned by");
        refused(ok.replace("\"caller_roles\":[\"CM\"]", "\"caller_roles\":[\"DF\"]"), "caller_roles must be exactly");
        refused(ok.replace("\"caller_roles\":[\"CM\"]", "\"caller_roles\":[\"CM\",\"DF\"]"), "caller_roles must be exactly");
    }

    @Test
    void profile_duplicateServiceId_isRefused() {
        String one = TestProfiles.cmPack("1");
        refused(one.replace("cm.consent.withdraw", "relay.consent.decision"), "Duplicate service id");
    }

    @Test
    void profile_versionOrRoleThatDisagreesWithItsPath_isRefused() {
        assertThrows(ProfileException.class, () -> ProfilePack.parse(TestProfiles.cmPack("2"), "1", Role.CM.name()));
        assertThrows(ProfileException.class, () -> ProfilePack.parse(TestProfiles.cmPack("1"), "1", Role.DF.name()));
    }

    @Test
    void profileSet_loadsTheFolderLayout_versionSlashRole() throws Exception {
        Path v1 = Files.createDirectories(dir.resolve("1"));
        Files.writeString(v1.resolve("CM.json"), TestProfiles.cmPack("1"));
        Files.writeString(v1.resolve("DF.json"), TestProfiles.dfPack("1"));
        ProfileSet s = ProfileSet.load(dir);
        assertEquals(java.util.Set.of("1"), s.versions());
        assertNotNull(s.pack("1", Role.CM.name()));
        assertNull(s.pack("1", Role.DP.name()));
        Files.writeString(v1.resolve("DP.json"), TestProfiles.dpPack("2"));   // content says version 2, folder says 1
        assertThrows(ProfileException.class, () -> ProfileSet.load(dir), "one bad pack refuses the whole set");
    }

    /** UT-PRO-02: the author's two vectors. */
    @Test
    void contractId_isUuidV5_andMatchesTheSpecVectors() {
        assertEquals(UUID.fromString("9f65a806-cd55-5d2d-af22-1420e2570d7a"), ContractIds.forService("1", "relay.consent.decision", "cm-a"));
        assertEquals(UUID.fromString("c66a28f3-bcfa-5ee1-918d-38a3d6db63fe"), ContractIds.forService("1", "fid.erasure.directive", "df-1"));
        assertEquals(5, ContractIds.forService("1", "x", "y").version());
    }

    @Test
    void contractId_isCaseSensitive_andUntrimmed_andDependsOnEveryPart() {
        UUID base = ContractIds.forService("1", "relay.consent.decision", "cm-a");
        assertNotEquals(base, ContractIds.forService("1", "relay.consent.decision", "CM-A"));
        assertNotEquals(base, ContractIds.forService("1", "relay.consent.decision", "cm-a "));
        assertNotEquals(base, ContractIds.forService("2", "relay.consent.decision", "cm-a"));
        assertNotEquals(base, ContractIds.forService("1", "relay.consent.decision", "cm-b"));
        assertEquals(base, ContractIds.forService("1", "relay.consent.decision", "cm-a"), "two computations agree");
    }
}
