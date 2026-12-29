package org.tsicoop.dxnode.profile;

import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.role.Role;
import org.tsicoop.dxnode.dpdp.DpdpNode;

/**
 * The closed set of relationship rules a profile may name. A rule says when a caller may use a service an
 * owner hosts, judged only from registry entries. The profile names the rule by its text, so a profile reads
 * like the specification; an unknown text refuses the profile.
 */
public enum Relationship implements RelationshipRule {

    /** A CM calling a fiduciary's callback service: the fiduciary's intermediary is that CM (spec decision D7). */
    CALLER_IS_OWNERS_INTERMEDIARY("owner.intermediary_cm_id == caller.cm_id", Role.DF, Role.CM) {
        @Override public boolean holds(RegistryNode owner, RegistryNode caller) { String cm = DpdpNode.of(caller).cmId; return cm != null && cm.equals(DpdpNode.of(owner).intermediaryCmId); }
    },
    /** A fiduciary calling a CM: only its own intermediary CM. */
    OWNER_IS_CALLERS_INTERMEDIARY("caller.intermediary_cm_id == owner.cm_id", Role.CM, Role.DF) {
        @Override public boolean holds(RegistryNode owner, RegistryNode caller) { String cm = DpdpNode.of(owner).cmId; return cm != null && cm.equals(DpdpNode.of(caller).intermediaryCmId); }
    },
    /** A processor serving the fiduciary that declares it. */
    CALLER_IN_OWNERS_PROCESSORS("caller in owner.declared_processors", Role.DF, Role.DP) {
        @Override public boolean holds(RegistryNode owner, RegistryNode caller) { return DpdpNode.of(owner).declaredProcessors.contains(caller.nodeId); }
    },
    /** A fiduciary calling a processor: any registered processor. */
    ANY_REGISTERED_PROCESSOR("any registered DP", Role.DP, Role.DF) {
        @Override public boolean holds(RegistryNode owner, RegistryNode caller) { return true; }
    },
    /**
     * Not usable in a profile. The node's built-in DPDP-ARTEFACTS contract uses it: a caller may use it exactly when
     * the role policy lets it call the owner.
     */
    ROLE_POLICY("role policy", null, null) {
        @Override public boolean holds(RegistryNode owner, RegistryNode caller) {
            try { org.tsicoop.dxnode.protocol.Protocol.require().requireMayCall(caller, owner, false); return true; }
            catch (org.tsicoop.dxnode.role.RoleException e) { return false; }
        }
    },
    /** CM to CM. */
    ANY_REGISTERED_CM("any registered CM", Role.CM, Role.CM) {
        @Override public boolean holds(RegistryNode owner, RegistryNode caller) { return true; }
    };

    public final String text;
    public final Role ownerRole;
    public final Role callerRole;

    Relationship(String text, Role ownerRole, Role callerRole) { this.text = text; this.ownerRole = ownerRole; this.callerRole = callerRole; }

    @Override public String text() { return text; }
    @Override public String ownerRole() { return ownerRole == null ? null : ownerRole.name(); }
    @Override public String callerRole() { return callerRole == null ? null : callerRole.name(); }

    /** True when {@code caller} may use a service hosted by {@code owner}. Both must also be routable; that is checked by the caller of this method. */
    @Override public abstract boolean holds(RegistryNode owner, RegistryNode caller);

    public static Relationship parse(String text) throws ProfileException {
        for (Relationship r : values()) if (r != ROLE_POLICY && r.text.equals(text)) return r;
        throw new ProfileException("Unknown relationship rule: '" + text + "'.");
    }
}
