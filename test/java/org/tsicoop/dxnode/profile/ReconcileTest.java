package org.tsicoop.dxnode.profile;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.tsicoop.dxnode.framework.NodeClock;
import org.tsicoop.dxnode.registry.RegistryClient;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.registry.RegistrySnapshot;
import org.tsicoop.dxnode.testsupport.MockRegistry;
import org.tsicoop.dxnode.testsupport.MutableClock;
import org.tsicoop.dxnode.testsupport.TestDb;
import org.tsicoop.dxnode.testsupport.TestProfiles;

import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/** Spec group UT-PRO: the channel reconcile loop, as a plan (pure) and applied to the database. */
class ReconcileTest {

    @TempDir Path dir;
    private MutableClock clock;

    @BeforeAll static void start() throws Exception { TestDb.start(); }

    @BeforeEach void setUp() throws Exception {
        TestDb.reset();
        clock = MutableClock.at("2026-11-27T10:00:00Z");
        NodeClock.set(clock);
    }
    @AfterEach void restore() { NodeClock.reset(); }

    private RegistrySnapshot snapshot(MockRegistry reg) throws Exception {
        reg.publish();
        RegistryClient c = reg.client(RegistryClient.Mode.TEST);
        assertTrue(c.refresh().accepted);
        return c.snapshot();
    }

    private static ReconcilePlan planFor(RegistrySnapshot s, String nodeId, ProfileSet p) {
        return ProfileReconciler.plan(s.node(nodeId), s, p);
    }

    private static Set<String> names(ReconcilePlan plan, boolean own) {
        return plan.contracts().stream().filter(c -> c.own == own && !c.service.id.equals("DPDP-ARTEFACTS")).map(c -> c.service.id + "@" + c.ownerNodeId).collect(Collectors.toCollection(TreeSet::new));
    }

    private static ReconcilePlan.Contract find(ReconcilePlan plan, String service, String owner) {
        return plan.contracts().stream().filter(c -> c.service.id.equals(service) && c.ownerNodeId.equals(owner)).findFirst().orElse(null);
    }

    private static Set<String> activeParticipants(ReconcilePlan.Contract c) {
        return c.participants.stream().filter(p -> p.active).map(p -> p.nodeId).collect(Collectors.toCollection(TreeSet::new));
    }

    /** UT-PRO-03: a node of role R owns exactly R's services. */
    @Test
    void plan_ownContracts_areExactlyTheNodesRolePack() throws Exception {
        RegistrySnapshot s = snapshot(MockRegistry.w1(clock, dir));
        ProfileSet p = TestProfiles.set("1");
        assertEquals(Set.of("cm.consent.withdraw@cm-a", "relay.consent.decision@cm-a"), names(planFor(s, "cm-a", p), true));
        assertEquals(Set.of("fid.erasure.directive@df-1", "fid.processor.ack@df-1"), names(planFor(s, "df-1", p), true));
        assertEquals(Set.of("proc.erasure.directive@dp-1"), names(planFor(s, "dp-1", p), true));
    }

    /** UT-PRO-04: each relationship rule, true and false. */
    @Test
    void plan_relationshipRules_areEvaluated_trueAndFalse() throws Exception {
        RegistrySnapshot s = snapshot(MockRegistry.w1(clock, dir).df("df-2", MockRegistry.CM_A));
        ProfileSet p = TestProfiles.set("1");

        // caller.intermediary_cm_id == owner.cm_id : DF calls its own CM
        assertEquals(Set.of("df-1"), activeParticipants(find(planFor(s, "cm-b", p), "cm.consent.withdraw", "cm-b")));
        assertEquals(Set.of("df-2"), activeParticipants(find(planFor(s, "cm-a", p), "cm.consent.withdraw", "cm-a")));
        // owner.intermediary_cm_id == caller.cm_id : CM calls its own fiduciary's callback (spec decision D7)
        assertEquals(Set.of("cm-b"), activeParticipants(find(planFor(s, "df-1", p), "fid.erasure.directive", "df-1")));
        assertEquals(Set.of("cm-a"), activeParticipants(find(planFor(s, "df-2", p), "fid.erasure.directive", "df-2")));
        // caller in owner.declared_processors : DP calls a fiduciary that declares it
        assertEquals(Set.of("dp-1"), activeParticipants(find(planFor(s, "df-1", p), "fid.processor.ack", "df-1")));
        assertEquals(Set.of(), activeParticipants(find(planFor(s, "df-2", p), "fid.processor.ack", "df-2")), "df-2 declares no processors");
        // any registered DP : a fiduciary calls any processor, declared by it or not
        assertEquals(Set.of("df-1", "df-2"), activeParticipants(find(planFor(s, "dp-1", p), "proc.erasure.directive", "dp-1")));
        // any registered CM
        assertEquals(Set.of("cm-b"), activeParticipants(find(planFor(s, "cm-a", p), "relay.consent.decision", "cm-a")));
    }

    /** UT-PRO-05: read-only copies of partners' services, only where the rule lets this node call them. */
    @Test
    void plan_copiesOfPartnerServices_existOnlyWhereTheNodeMayCall() throws Exception {
        RegistrySnapshot s = snapshot(MockRegistry.w1(clock, dir));
        ProfileSet p = TestProfiles.set("1");
        ReconcilePlan df = planFor(s, "df-1", p);
        assertEquals(Set.of("cm.consent.withdraw@cm-b", "proc.erasure.directive@dp-1"), names(df, false),
                "df-1 may call its own CM-B and a processor, and not CM-A");
        assertEquals(Set.of("df-1"), activeParticipants(find(df, "cm.consent.withdraw", "cm-b")));
        assertEquals(Set.of("fid.processor.ack@df-1"), names(planFor(s, "dp-1", p), false));
        assertEquals(Set.of("relay.consent.decision@cm-a", "fid.erasure.directive@df-1"), names(planFor(s, "cm-b", p), false),
                "cm-b copies the other CM's relay service and the callback service of its own fiduciary");
        ReconcilePlan.Contract copy = find(df, "cm.consent.withdraw", "cm-b");
        assertEquals(ContractIds.forService("1", "cm.consent.withdraw", "cm-b"), copy.id, "same id the owner computes");
        assertFalse(copy.own);
    }

    /** UT-PRO-06: suspension is immediate once the snapshot says so. */
    @Test
    void plan_suspendedEntry_suspendsParticipationAtOnce() throws Exception {
        MockRegistry reg = MockRegistry.w1(clock, dir);
        ProfileSet p = TestProfiles.set("1");
        RegistrySnapshot before = snapshot(reg);
        assertEquals(Set.of("df-1"), activeParticipants(find(planFor(before, "cm-b", p), "cm.consent.withdraw", "cm-b")));

        reg.suspend("df-1").publish();
        RegistryClient c = reg.client(RegistryClient.Mode.TEST);
        c.refresh();
        RegistrySnapshot after = c.snapshot();
        ReconcilePlan.Contract mine = find(planFor(after, "cm-b", p), "cm.consent.withdraw", "cm-b");
        assertEquals(Set.of(), activeParticipants(mine));
        assertEquals(1, mine.participants.size(), "still listed, so the row is suspended rather than forgotten");

        MockRegistry reg2 = MockRegistry.w1(clock, dir).suspend("cm-b");
        RegistrySnapshot s2 = snapshot(reg2);
        assertEquals(Set.of(), activeParticipants(find(planFor(s2, "df-1", p), "cm.consent.withdraw", "cm-b")), "df-1's copy of a suspended CM's service");
    }

    /** UT-PRO-07: adding a CM creates its channels and changes nothing on an existing fiduciary. */
    @Test
    void plan_addingACm_changesNothingOnAnExistingFiduciary() throws Exception {
        ProfileSet p = TestProfiles.set("1");
        ReconcilePlan w1Df = planFor(snapshot(MockRegistry.w1(clock, dir)), "df-1", p);
        RegistrySnapshot s2 = snapshot(MockRegistry.w2(clock, dir));
        ReconcilePlan w2Df = planFor(s2, "df-1", p);
        assertEquals(describe(w1Df), describe(w2Df), "df-1's plan is identical with cm-c in the registry");
        ReconcilePlan cmC = planFor(s2, "cm-c", p);
        assertEquals(Set.of("cm.consent.withdraw@cm-c", "relay.consent.decision@cm-c"), names(cmC, true));
        assertTrue(names(planFor(s2, "cm-a", p), false).contains("relay.consent.decision@cm-c"), "existing CMs gain a copy of cm-c's service");
    }

    private static List<String> describe(ReconcilePlan plan) {
        return plan.contracts().stream().sorted(Comparator.comparing(c -> c.id.toString()))
                .map(c -> c.id + ":" + c.own + ":" + c.participants.stream().map(x -> x.nodeId + "=" + x.active).sorted().collect(Collectors.joining(",")))
                .collect(Collectors.toList());
    }

    @Test
    void plan_isDeterministic() throws Exception {
        RegistrySnapshot s = snapshot(MockRegistry.w2(clock, dir));
        ProfileSet p = TestProfiles.set("1");
        assertEquals(describe(planFor(s, "cm-a", p)), describe(planFor(s, "cm-a", p)));
    }

    @Test
    void plan_nodeThatDoesNotListTheVersion_getsNothing() throws Exception {
        RegistrySnapshot s = snapshot(MockRegistry.w1(clock, dir).versions("df-1", "7"));
        assertTrue(names(planFor(s, "df-1", TestProfiles.set("1")), true).isEmpty());
        assertTrue(names(planFor(s, "df-1", TestProfiles.set("1")), false).isEmpty());
        // and a partner that lacks the version gets no channel from a node that has it
        RegistrySnapshot s2 = snapshot(MockRegistry.w1(clock, dir).versions("cm-b", "7"));
        assertFalse(names(planFor(s2, "df-1", TestProfiles.set("1")), false).contains("cm.consent.withdraw@cm-b"));
    }

    // ------------------------------------------------------------------ applied to the database

    private static int count(String sql) throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) { rs.next(); return rs.getInt(1); }
    }

    private static String scalar(String sql) throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) { return rs.next() ? rs.getString(1) : null; }
    }

    private String dump() throws Exception {
        StringBuilder sb = new StringBuilder();
        try (Connection c = TestDb.connection(); Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT d.contract_id, d.name, d.version, d.status, d.receiver_node_id, d.interaction_type, d.schema_definition::text, d.metadata::text, "
                     + "coalesce((SELECT string_agg(p.node_id || '=' || p.status, ',' ORDER BY p.node_id) FROM contract_participants p WHERE p.contract_id = d.contract_id), '') "
                     + "FROM data_contracts d ORDER BY d.contract_id")) {
            while (rs.next()) for (int i = 1; i <= 9; i++) sb.append(rs.getString(i)).append('|');
        }
        return sb.toString();
    }

    /** UT-PRO-09: running reconcile twice changes nothing. */
    @Test
    void apply_isIdempotent() throws Exception {
        RegistrySnapshot s = snapshot(MockRegistry.w1(clock, dir));
        ReconcilePlan plan = planFor(s, "df-1", TestProfiles.set("1"));
        ContractStore.apply(plan);
        String first = dump();
        ContractStore.apply(plan);
        assertEquals(first, dump());
        assertEquals(4, count("SELECT count(*) FROM data_contracts WHERE metadata->>'profile_version' = '1'"));
        assertEquals(3, count("SELECT count(*) FROM data_contracts WHERE metadata->>'service' = 'DPDP-ARTEFACTS'"), "df-1 owns one and copies its CM's and its processor's");
        assertEquals("system", scalar("SELECT CASE WHEN (metadata->>'system')::boolean THEN 'system' END FROM data_contracts LIMIT 1"),
                "profile contracts are marked system, so the console and API already refuse to edit, invite to or suspend them");
    }

    @Test
    void apply_writesTheContractTermsFromTheProfile() throws Exception {
        RegistrySnapshot s = snapshot(MockRegistry.w1(clock, dir));
        ContractStore.apply(planFor(s, "cm-a", TestProfiles.set("1")));
        UUID id = ContractIds.forService("1", "relay.consent.decision", "cm-a");
        assertEquals("sync", scalar("SELECT interaction_type FROM data_contracts WHERE contract_id = '" + id + "'"));
        assertEquals("cm-a", scalar("SELECT receiver_node_id FROM data_contracts WHERE contract_id = '" + id + "'"));
        assertEquals("10000", scalar("SELECT metadata->>'sync_timeout_ms' FROM data_contracts WHERE contract_id = '" + id + "'"));
        assertEquals("1", scalar("SELECT version FROM data_contracts WHERE contract_id = '" + id + "'"));
        assertNotNull(scalar("SELECT metadata->'response_schema'->>'type' FROM data_contracts WHERE contract_id = '" + id + "'"));
        assertEquals("Active", scalar("SELECT status FROM contract_participants WHERE contract_id = '" + id + "' AND node_id = 'cm-b'"));
    }

    /** UT-PRO-06 applied: after a refresh brings in a suspension the stored participant is Suspended, no restart. */
    @Test
    void apply_suspendsTheParticipantWhenTheRegistrySuspendsIt() throws Exception {
        MockRegistry reg = MockRegistry.w1(clock, dir);
        ProfileSet p = TestProfiles.set("1");
        ContractStore.apply(planFor(snapshot(reg), "cm-b", p));
        UUID id = ContractIds.forService("1", "cm.consent.withdraw", "cm-b");
        assertEquals("Active", scalar("SELECT status FROM contract_participants WHERE contract_id = '" + id + "' AND node_id = 'df-1'"));
        reg.suspend("df-1").publish();
        RegistryClient c = reg.client(RegistryClient.Mode.TEST);
        c.refresh();
        ContractStore.apply(planFor(c.snapshot(), "cm-b", p));
        assertEquals("Suspended", scalar("SELECT status FROM contract_participants WHERE contract_id = '" + id + "' AND node_id = 'df-1'"));
        reg.activate("df-1").publish();
        c.refresh();
        ContractStore.apply(planFor(c.snapshot(), "cm-b", p));
        assertEquals("Active", scalar("SELECT status FROM contract_participants WHERE contract_id = '" + id + "' AND node_id = 'df-1'"));
    }

    /** UT-PRO-08: terms are frozen; a new profile version makes new contracts; the old ones run until retired. */
    @Test
    void apply_termsAreFrozen_andANewVersionMakesNewContracts() throws Exception {
        MockRegistry reg = MockRegistry.w1(clock, dir);
        ContractStore.apply(planFor(snapshot(reg), "cm-a", TestProfiles.set("1")));
        UUID v1 = ContractIds.forService("1", "relay.consent.decision", "cm-a");
        String schemaBefore = scalar("SELECT schema_definition::text FROM data_contracts WHERE contract_id = '" + v1 + "'");

        // The profile file for version 1 is edited in place: the stored contract must not follow it.
        ProfileSet edited = new ProfileSet();
        edited.add(ProfilePack.parse(TestProfiles.cmPack("1").replace("purpose_code", "purpose_code_changed"), "1", org.tsicoop.dxnode.role.Role.CM.name()));
        ContractStore.apply(planFor(snapshot(MockRegistry.w1(clock, dir)), "cm-a", edited));
        assertEquals(schemaBefore, scalar("SELECT schema_definition::text FROM data_contracts WHERE contract_id = '" + v1 + "'"), "terms frozen");

        // Version 2 arrives alongside: new ids, version 1 keeps running.
        MockRegistry both = MockRegistry.w1(clock, dir).versions("cm-a", "1", "2").versions("cm-b", "1", "2");
        ContractStore.apply(planFor(snapshot(both), "cm-a", TestProfiles.set("1", "2")));
        UUID v2 = ContractIds.forService("2", "relay.consent.decision", "cm-a");
        assertNotEquals(v1, v2);
        assertEquals("Active", scalar("SELECT status FROM data_contracts WHERE contract_id = '" + v1 + "'"));
        assertEquals("Active", scalar("SELECT status FROM data_contracts WHERE contract_id = '" + v2 + "'"));

        // The node stops listing version 1: its contracts retire, and their participants are suspended.
        MockRegistry only2 = MockRegistry.w1(clock, dir).versions("cm-a", "2").versions("cm-b", "2");
        ContractStore.apply(planFor(snapshot(only2), "cm-a", TestProfiles.set("1", "2")));
        assertEquals("Retired", scalar("SELECT status FROM data_contracts WHERE contract_id = '" + v1 + "'"));
        assertEquals("Active", scalar("SELECT status FROM data_contracts WHERE contract_id = '" + v2 + "'"));
        assertEquals("0", scalar("SELECT count(*) FROM contract_participants WHERE contract_id = '" + v1 + "' AND status = 'Active'"));
    }

    /** UT-PRO-10: data contracts are not profile-derived and are never touched by reconcile. */
    @Test
    void apply_neverTouchesDataContracts() throws Exception {
        try (Connection c = TestDb.connection(); Statement st = c.createStatement()) {
            st.executeUpdate("INSERT INTO data_contracts (contract_id, name, receiver_node_id, schema_definition, metadata, pii_fields, interaction_type, status) "
                    + "VALUES ('11111111-1111-1111-1111-111111111111', 'loan-data', 'df-1', '{}'::jsonb, '{\"format\":\"json\"}'::jsonb, '{}', 'async', 'Active')");
            st.executeUpdate("INSERT INTO contract_participants (contract_id, node_id, status) VALUES ('11111111-1111-1111-1111-111111111111', 'dp-1', 'Active')");
        }
        ContractStore.apply(planFor(snapshot(MockRegistry.w1(clock, dir)), "df-1", TestProfiles.set("1")));
        assertEquals("Active", scalar("SELECT status FROM data_contracts WHERE contract_id = '11111111-1111-1111-1111-111111111111'"));
        assertEquals("Active", scalar("SELECT status FROM contract_participants WHERE contract_id = '11111111-1111-1111-1111-111111111111'"));
        // a node that drops every version retires profile contracts but still leaves data contracts alone
        ContractStore.apply(new ReconcilePlan());
        assertEquals("Active", scalar("SELECT status FROM data_contracts WHERE contract_id = '11111111-1111-1111-1111-111111111111'"));
        assertEquals("0", scalar("SELECT count(*) FROM data_contracts WHERE metadata->>'profile_version' IS NOT NULL AND status <> 'Retired'"));
    }

    /** A relationship that stops holding (the fiduciary changes its CM) suspends the old participant. */
    @Test
    void apply_suspendsAParticipantWhoseRelationshipNoLongerHolds() throws Exception {
        ProfileSet p = TestProfiles.set("1");
        ContractStore.apply(planFor(snapshot(MockRegistry.w1(clock, dir)), "cm-b", p));
        UUID id = ContractIds.forService("1", "cm.consent.withdraw", "cm-b");
        assertEquals("Active", scalar("SELECT status FROM contract_participants WHERE contract_id = '" + id + "' AND node_id = 'df-1'"));
        MockRegistry moved = new MockRegistry(clock, dir).cm("cm-a", MockRegistry.CM_A, "a.example.in").cm("cm-b", MockRegistry.CM_B, "b.example.in")
                .df("df-1", MockRegistry.CM_A).dp("dp-1");     // df-1 now uses cm-a
        ContractStore.apply(planFor(snapshot(moved), "cm-b", p));
        assertEquals("Suspended", scalar("SELECT status FROM contract_participants WHERE contract_id = '" + id + "' AND node_id = 'df-1'"));
    }
}
