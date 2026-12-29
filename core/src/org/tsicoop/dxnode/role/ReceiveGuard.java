package org.tsicoop.dxnode.role;

import org.tsicoop.dxnode.protocol.Protocol;
import org.tsicoop.dxnode.registry.RegistryClient;
import org.tsicoop.dxnode.registry.RegistryException;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.registry.RegistryNode.Role;

/**
 * Enforcement point 4: receive, at the receiver node, independent of the caller's own check. The caller is
 * the node whose signature verified on the authenticated channel, and its role is the registry's. A claim
 * the sender makes about its role is never used; if it disagrees with the registry the message is refused.
 */
public final class ReceiveGuard {

    private ReceiveGuard() {}

    /**
     * @param signerNodeId the node id from the verified peer signature
     * @param claimedRole  a role the sender asserted, or null when it asserted none
     */
    public static RegistryNode check(RegistryClient registry, String localNodeId, String signerNodeId, Role claimedRole,
                                     boolean liveShare) throws RoleException, RegistryException {
        RegistryNode local = registry.snapshot().node(localNodeId);
        if (local == null) throw new RegistryException(RegistryException.UNKNOWN_CM, "This node (" + localNodeId + ") is not in the registry.");
        RegistryNode caller = registry.requireRoutable(signerNodeId);
        if (claimedRole != null && claimedRole != caller.role) {
            throw new RoleException(RoleException.ROLE_NOT_PERMITTED,
                    signerNodeId + " claims " + claimedRole + " but the registry lists it as " + caller.role + ".");
        }
        Protocol.require().requireMayCall(caller, local, liveShare);
        return caller;
    }
}
