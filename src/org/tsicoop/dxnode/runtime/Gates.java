package org.tsicoop.dxnode.runtime;

import org.tsicoop.dxnode.registry.RegistryException;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.role.ReceiveGuard;
import org.tsicoop.dxnode.role.RoleException;
import org.tsicoop.dxnode.role.SendGuard;
import org.tsicoop.dxnode.role.InvitationAcceptGuard;

/**
 * The role-lock enforcement points (send, receive, invitee) wired to the running node's registry. Each call
 * either returns or throws a refusal whose message starts with a protocol code, so callers can report it.
 */
public final class Gates {

    private Gates() {}

    /** Enforcement point 3: before sending to {@code calleeNodeId}. */
    public static RegistryNode beforeSend(String calleeNodeId) throws RoleException, RegistryException {
        NodeRuntime r = RuntimeHolder.require();
        return SendGuard.check(r.client(), r.localNodeId(), r.role(), calleeNodeId, false);
    }

    /** Enforcement point 4: on receiving a verified peer call from {@code signerNodeId}. */
    public static RegistryNode onReceive(String signerNodeId) throws RoleException, RegistryException {
        NodeRuntime r = RuntimeHolder.require();
        return ReceiveGuard.check(r.client(), r.localNodeId(), signerNodeId, null, false);
    }

    /** At the inviting node: the invitee must be routable and a role that may take part in a data contract. */
    public static void inviteeAllowed(String inviteeNodeId) throws RoleException, RegistryException {
        NodeRuntime r = RuntimeHolder.require();
        InvitationAcceptGuard.checkInvitee(r.client().requireRoutable(inviteeNodeId));
        beforeSend(inviteeNodeId);
    }
}
