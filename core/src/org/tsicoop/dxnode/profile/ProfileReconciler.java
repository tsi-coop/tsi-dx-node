package org.tsicoop.dxnode.profile;

import org.tsicoop.dxnode.protocol.Protocol;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.registry.RegistrySnapshot;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * The reconcile step (spec 5.3), as a pure function of the registry snapshot and the profile. It runs at
 * start and after every accepted registry refresh, and gives the same answer for the same inputs.
 *
 * For each profile version this node supports (its registry entry lists it and a pack is loaded):
 *   1. it owns the services of its own role's pack;
 *   2. each registry entry whose role may call one of them under the service's relationship rule is a participant,
 *      Active while the entry is routable and supports the version, Suspended otherwise;
 *   3. for each entry that hosts a service this node may call, there is a read-only local copy with this node as a participant.
 * A version the registry no longer lists for this node produces nothing, so its contracts fall out of the plan
 * and are retired. Contract terms are never edited: a new version means new contracts with new ids.
 */
public final class ProfileReconciler {

    /** Version label of the node's built-in contracts, which do not depend on a profile version. */
    public static final String BUILTIN_VERSION = "0";

    private ProfileReconciler() {}

    public static ReconcilePlan plan(RegistryNode local, RegistrySnapshot snapshot, ProfileSet profiles) {
        ReconcilePlan plan = new ReconcilePlan();

        // The protocol's built-in services: every node owns its own, and may use another's when the rule lets it.
        for (Service builtIn : builtIns(local)) {
            ReconcilePlan.Contract mine = new ReconcilePlan.Contract(
                    ContractIds.forService(BUILTIN_VERSION, builtIn.id, local.nodeId), BUILTIN_VERSION, builtIn, local.nodeId, true);
            for (RegistryNode other : snapshot.nodes()) {
                if (other.nodeId.equals(local.nodeId)) continue;
                if (builtIn.relationship.holds(local, other)) mine.participants.add(new ReconcilePlan.Participant(other.nodeId, other.routable() && local.routable()));
                for (Service hosted : builtIns(other)) {
                    if (!hosted.id.equals(builtIn.id) || !hosted.relationship.holds(other, local)) continue;
                    ReconcilePlan.Contract theirs = new ReconcilePlan.Contract(
                            ContractIds.forService(BUILTIN_VERSION, hosted.id, other.nodeId), BUILTIN_VERSION, hosted, other.nodeId, false);
                    theirs.participants.add(new ReconcilePlan.Participant(local.nodeId, other.routable() && local.routable()));
                    plan.add(theirs);
                }
            }
            plan.add(mine);
        }
        for (String version : local.profileVersions) {
            if (!profiles.versions().contains(version)) continue;

            // 1 and 2: services this node owns
            for (String localRole : local.roles) {
                ProfilePack own = profiles.pack(version, localRole);
                if (own == null) continue;
                for (Service svc : own.services()) {
                    ReconcilePlan.Contract c = new ReconcilePlan.Contract(
                            ContractIds.forService(version, svc.id, local.nodeId), version, svc, local.nodeId, true);
                    for (RegistryNode caller : snapshot.nodes()) {
                        if (caller.nodeId.equals(local.nodeId) || !caller.roles.contains(svc.callerRole)) continue;
                        if (!svc.relationship.holds(local, caller)) continue;
                        c.participants.add(new ReconcilePlan.Participant(caller.nodeId,
                                caller.routable() && caller.profileVersions.contains(version) && local.routable()));
                    }
                    plan.add(c);
                }
            }

            // 3: partners' services this node may call
            for (String ownerRole : Protocol.require().roles()) {
                ProfilePack pack = profiles.pack(version, ownerRole);
                if (pack == null) continue;
                for (Service svc : pack.services()) {
                    if (!local.roles.contains(svc.callerRole)) continue;
                    for (RegistryNode owner : snapshot.nodes()) {
                        if (owner.nodeId.equals(local.nodeId) || !owner.roles.contains(ownerRole) || !owner.profileVersions.contains(version)) continue;
                        if (!svc.relationship.holds(owner, local)) continue;
                        ReconcilePlan.Contract c = new ReconcilePlan.Contract(
                                ContractIds.forService(version, svc.id, owner.nodeId), version, svc, owner.nodeId, false);
                        c.participants.add(new ReconcilePlan.Participant(local.nodeId, owner.routable() && local.routable()));
                        plan.add(c);
                    }
                }
            }
        }
        return plan;
    }

    /** The versions this node will run: those its registry entry lists and a pack exists for. */
    public static List<String> activeVersions(RegistryNode local, ProfileSet profiles) {
        List<String> v = new ArrayList<>();
        for (String x : local.profileVersions) if (profiles.versions().contains(x)) v.add(x);
        return v;
    }

    /** Contract id helper for callers that only have names. */
    public static UUID contractId(String version, String service, String ownerNodeId) {
        return ContractIds.forService(version, service, ownerNodeId);
    }

    private static java.util.List<Service> builtIns(RegistryNode node) {
        java.util.List<Service> all = new ArrayList<>();
        for (String role : node.roles) all.addAll(Protocol.require().builtInServices(role));
        return all;
    }
}
