package org.tsicoop.dxnode.profile;

import org.tsicoop.dxnode.registry.RegistryNode;

/**
 * When a caller may use a service an owner hosts, judged only from registry entries. A profile names the rule by its
 * text; the pack supplies the closed set of rules.
 */
public interface RelationshipRule {

    String text();

    /** The role whose services the rule is for, and the role that may call them. */
    String ownerRole();

    String callerRole();

    /** Both must also be routable; that is checked by the caller of this method. */
    boolean holds(RegistryNode owner, RegistryNode caller);
}
