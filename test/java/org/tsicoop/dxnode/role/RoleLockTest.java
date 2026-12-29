package org.tsicoop.dxnode.role;

import org.tsicoop.dxnode.dpdp.DpdpNode;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.tsicoop.dxnode.framework.NodeClock;
import org.tsicoop.dxnode.registry.RegistryClient;
import org.tsicoop.dxnode.registry.RegistryException;
import org.tsicoop.dxnode.testsupport.MockRegistry;
import org.tsicoop.dxnode.testsupport.MutableClock;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;
import static org.tsicoop.dxnode.role.ContractCreateGuard.Kind.DATA;
import static org.tsicoop.dxnode.role.ContractCreateGuard.Kind.SERVICE;

/**
 * Spec group UT-ROL: the role lock. Each of the four enforcement points is tested on its own, directly,
 * without any switch in production code. Roles come from the mock registry; nothing here trusts a claim.
 */
class RoleLockTest {

    private static final ObjectMapper M = new ObjectMapper();
    @TempDir Path dir;
    private MutableClock clock;

    @BeforeEach void setUp() { clock = MutableClock.at("2026-11-27T10:00:00Z"); NodeClock.set(clock); }
    @AfterEach void restore() { NodeClock.reset(); }

    private RegistryClient load(MockRegistry reg) {
        reg.publish();
        RegistryClient c = reg.client(RegistryClient.Mode.TEST);
        assertTrue(c.refresh().accepted);
        return c;
    }

    /** W1 plus a second fiduciary that declares no processors. */
    private RegistryClient world() { return load(MockRegistry.w1(clock, dir).df("df-2", MockRegistry.CM_B)); }

    private static String codeOfSend(RegistryClient c, String local, Role cfg, String callee, boolean share) {
        try { SendGuard.check(c, local, cfg.name(), callee, share); return "ALLOWED"; }
        catch (RoleException e) { return e.code(); }
        catch (RegistryException e) { return e.standardCode(); }
    }

    private static String codeOfReceive(RegistryClient c, String local, String signer, Role claimed, boolean share) {
        try { ReceiveGuard.check(c, local, signer, claimed == null ? null : claimed.name(), share); return "ALLOWED"; }
        catch (RoleException e) { return e.code(); }
        catch (RegistryException e) { return e.standardCode(); }
    }

    private static final String DENIED = "ERR_ROLE_NOT_PERMITTED";

    // ------------------------------------------------------------------ point 1: contract create

    /** UT-ROL-04 */
    @Test
    void contractCreate_cmCreatingADataContract_isRefused() {
        RoleException e = assertThrows(RoleException.class, () -> ContractCreateGuard.check(Role.CM, DATA, true, null));
        assertEquals(DENIED, e.code());
    }

    @Test
    void contractCreate_dfAndDp_mayCreateDataContracts() throws Exception {
        ContractCreateGuard.check(Role.DF, DATA, false, null);
        ContractCreateGuard.check(Role.DP, DATA, false, null);
    }

    @Test
    void contractCreate_serviceContractOffProfile_isRefusedForEveryRole() {
        for (Role r : Role.values()) {
            assertEquals(DENIED, assertThrows(RoleException.class, () -> ContractCreateGuard.check(r, SERVICE, false, null)).code(), r.name());
        }
    }

    /** UT-ROL-11 (create side) */
    @Test
    void contractCreate_cmServiceContract_needsAClosedSchema() throws Exception {
        JsonNode closed = M.readTree("{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"purpose_code\":{\"type\":\"string\"}}}");
        JsonNode open = M.readTree("{\"type\":\"object\",\"properties\":{\"purpose_code\":{\"type\":\"string\"}}}");
        ContractCreateGuard.check(Role.CM, SERVICE, true, closed);
        assertEquals(DENIED, assertThrows(RoleException.class, () -> ContractCreateGuard.check(Role.CM, SERVICE, true, open)).code());
        assertEquals(DENIED, assertThrows(RoleException.class, () -> ContractCreateGuard.check(Role.CM, SERVICE, true, null)).code());
    }

    // ------------------------------------------------------------------ point 2: invitation accept

    /** UT-ROL-05 */
    @Test
    void invitationAccept_cmAcceptingADataContract_isRefused() throws Exception {
        assertEquals(DENIED, assertThrows(RoleException.class, () -> InvitationAcceptGuard.checkAccept(Role.CM, DATA)).code());
        InvitationAcceptGuard.checkAccept(Role.DF, DATA);
        InvitationAcceptGuard.checkAccept(Role.DP, DATA);
    }

    @Test
    void invitation_inviteeMustBeRoutableAndNotACm() throws Exception {
        RegistryClient c = load(MockRegistry.w1(clock, dir));
        InvitationAcceptGuard.checkInvitee(c.requireRoutable("dp-1"));
        assertEquals(DENIED, assertThrows(RoleException.class, () -> InvitationAcceptGuard.checkInvitee(c.requireRoutable("cm-a"))).code());
        MockRegistry reg = MockRegistry.w1(clock, dir).retiring("dp-1");
        InvitationAcceptGuard.checkInvitee(load(reg).requireRoutable("dp-1"));          // RETIRING is still routable
    }

    // ------------------------------------------------------------------ point 3: send (caller side)

    /** UT-ROL-06 */
    @Test
    void send_fiduciaryToACmThatIsNotItsIntermediary_isRefusedAtTheCaller() {
        RegistryClient c = world();
        assertEquals(DENIED, codeOfSend(c, "df-1", Role.DF, "cm-a", false));
        assertEquals("ALLOWED", codeOfSend(c, "df-1", Role.DF, "cm-b", false));
    }

    /** UT-ROL-07 */
    @Test
    void send_processorToAnyCm_isRefusedAtTheCaller() {
        RegistryClient c = world();
        assertEquals(DENIED, codeOfSend(c, "dp-1", Role.DP, "cm-a", false));
        assertEquals(DENIED, codeOfSend(c, "dp-1", Role.DP, "cm-b", false));
    }

    /** UT-ROL-03 (caller side): a node configured with a role the registry does not list is refused. */
    @Test
    void send_nodeConfiguredWithARoleTheRegistryDoesNotList_isRefused() {
        RegistryClient c = world();
        assertEquals(DENIED, codeOfSend(c, "dp-1", Role.CM, "cm-b", false), "dp-1 is a DP in the registry");
        assertEquals("ERR_CM_NOT_REGISTERED", codeOfSend(c, "ghost", Role.CM, "cm-b", false));
    }

    @Test
    void send_toASuspendedOrAbsentNode_isRefusedWithTheRegistryError() throws Exception {
        MockRegistry reg = MockRegistry.w1(clock, dir);
        RegistryClient c = load(reg);
        assertEquals("ALLOWED", codeOfSend(c, "df-1", Role.DF, "cm-b", false));
        reg.suspend("cm-b").publish();
        c.refresh();
        assertEquals("ERR_CM_NOT_REGISTERED", codeOfSend(c, "df-1", Role.DF, "cm-b", false));
        assertEquals("ERR_CM_NOT_REGISTERED", codeOfSend(c, "df-1", Role.DF, "ghost", false));
    }

    // ------------------------------------------------------------------ point 4: receive (receiver side)

    /** UT-ROL-08: the caller's own check is bypassed; the receiver refuses on its own. */
    @Test
    void receive_forbiddenCallerIsRefusedByTheReceiverAlone() {
        RegistryClient c = world();
        assertEquals(DENIED, codeOfReceive(c, "cm-a", "df-1", null, false), "cm-a is not df-1's intermediary");
        assertEquals(DENIED, codeOfReceive(c, "cm-a", "dp-1", null, false), "a processor never reaches a CM");
        assertEquals(DENIED, codeOfReceive(c, "dp-1", "cm-a", null, false), "a CM never reaches a processor");
        assertEquals("ALLOWED", codeOfReceive(c, "cm-b", "df-1", null, false));
    }

    /** UT-ROL-03: the registry's role is used; a disagreeing claim is refused. */
    @Test
    void receive_registryRoleWins_andADisagreeingClaimIsRefused() throws Exception {
        RegistryClient c = load(MockRegistry.w5(clock, dir));
        assertEquals(DENIED, codeOfReceive(c, "cm-a", "x-1", Role.CM, false), "x-1 claims CM, registry says DP");
        assertEquals(Role.DP, ReceiveGuardRole(c, "x-1"));
    }

    private static Role ReceiveGuardRole(RegistryClient c, String nodeId) throws Exception { return DpdpNode.of(c.requireRoutable(nodeId)).role; }

    @Test
    void receive_fromASuspendedSigner_isRefused() throws Exception {
        MockRegistry reg = MockRegistry.w1(clock, dir);
        RegistryClient c = load(reg);
        reg.suspend("df-1").publish();
        c.refresh();
        assertEquals("ERR_CM_NOT_REGISTERED", codeOfReceive(c, "cm-b", "df-1", null, false));
    }

    // ------------------------------------------------------------------ allowed paths and relationship rules

    /** UT-ROL-09 and the CM-to-DF callback rule (spec decision D7). */
    @Test
    void allowedPaths_stillWork_andCallbackIsLimitedToTheFiduciarysOwnCm() {
        RegistryClient c = world();
        assertEquals("ALLOWED", codeOfSend(c, "df-1", Role.DF, "cm-b", false));      // DF to its CM-B
        assertEquals("ALLOWED", codeOfSend(c, "cm-a", Role.CM, "cm-b", false));      // CM to CM
        assertEquals("ALLOWED", codeOfSend(c, "df-1", Role.DF, "dp-1", false));      // DF to a processor
        assertEquals("ALLOWED", codeOfSend(c, "dp-1", Role.DP, "df-1", false));      // DP to its fiduciary (ack)
        assertEquals("ALLOWED", codeOfSend(c, "cm-b", Role.CM, "df-1", false));      // CM-B to its own fiduciary (callback)
        assertEquals(DENIED, codeOfSend(c, "cm-a", Role.CM, "df-1", false));         // CM-A is not df-1's intermediary
        assertEquals(DENIED, codeOfSend(c, "cm-b", Role.CM, "dp-1", false));         // a CM never calls a processor
    }

    @Test
    void fiduciaryMayCallAnyProcessor_butAProcessorMayCallOnlyTheFiduciariesThatDeclareIt() {
        RegistryClient c = world();
        assertEquals(DENIED, codeOfSend(c, "dp-1", Role.DP, "df-2", false), "df-2 declares no processors");
        assertEquals("ALLOWED", codeOfSend(c, "df-2", Role.DF, "dp-1", false), "a fiduciary may call any registered processor, declared or not");
    }

    /** UT-ROL-10 (SHR-002): fiduciary to fiduciary needs a live share artefact; none exists in phase 1. */
    @Test
    void fiduciaryToFiduciary_isRefusedWithoutALiveShare() {
        RegistryClient c = world();
        assertEquals("ERR_SHARE_NOT_CONSENTED", codeOfSend(c, "df-1", Role.DF, "df-2", false));
        assertEquals("ALLOWED", codeOfSend(c, "df-1", Role.DF, "df-2", true));
        assertEquals("ERR_SHARE_NOT_CONSENTED", codeOfReceive(c, "df-2", "df-1", null, false));
    }

    // ------------------------------------------------------------------ no-PII guard (receive side)

    /** UT-ROL-11 (receive side, BLD-001) */
    @Test
    void noPii_fieldOutsideTheSchema_isRefusedAtACm() throws Exception {
        JsonNode schema = M.readTree("{\"type\":\"object\",\"additionalProperties\":false,\"properties\":"
                + "{\"purpose_code\":{\"type\":\"string\"},\"subject\":{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"token\":{\"type\":\"string\"}}}}}");
        NoPiiGuard.rejectUndeclaredFields(M.readTree("{\"purpose_code\":\"KYC\",\"subject\":{\"token\":\"sub_1\"}}"), schema);
        assertEquals("ERR_PII_IN_PAYLOAD", assertThrows(RoleException.class,
                () -> NoPiiGuard.rejectUndeclaredFields(M.readTree("{\"purpose_code\":\"KYC\",\"phone\":\"9999999999\"}"), schema)).code());
        assertEquals("ERR_PII_IN_PAYLOAD", assertThrows(RoleException.class,
                () -> NoPiiGuard.rejectUndeclaredFields(M.readTree("{\"subject\":{\"token\":\"sub_1\",\"name\":\"A\"}}"), schema)).code());
    }
}
