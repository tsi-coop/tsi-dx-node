package org.tsicoop.dxnode.role;

import org.tsicoop.dxnode.protocol.ErrorCodes;
import org.tsicoop.dxnode.registry.RegistryNode;

/** Enforcement point 2: invitation accept (and who may be invited). Data contracts are for fiduciaries and processors only. */
public final class InvitationAcceptGuard {

    private InvitationAcceptGuard() {}

    /** At the receiving node: a CM cannot accept or even host an invitation to a data contract. */
    public static void checkAccept(Role local, ContractCreateGuard.Kind kind) throws RoleException {
        if (kind == ContractCreateGuard.Kind.DATA && local == Role.CM) {
            throw new RoleException(ErrorCodes.ROLE_NOT_PERMITTED, "A CM cannot accept a data-contract invitation.");
        }
    }

    /** At the inviting node: the invitee must be a registry-routable node whose role may take part in a data contract. */
    public static void checkInvitee(RegistryNode invitee) throws RoleException {
        if (!invitee.routable()) throw new RoleException(ErrorCodes.ROLE_NOT_PERMITTED, invitee.nodeId + " is " + invitee.status + ".");
        if (invitee.roles.contains(Role.CM.name())) throw new RoleException(ErrorCodes.ROLE_NOT_PERMITTED, "A CM cannot take part in a data contract.");
    }
}
