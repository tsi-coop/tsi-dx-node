package org.tsicoop.dxnode.role;

import org.tsicoop.dxnode.protocol.Reason;
import org.tsicoop.dxnode.protocol.Protocol;
import org.tsicoop.dxnode.registry.RegistryClient;
import org.tsicoop.dxnode.registry.RegistryException;
import org.tsicoop.dxnode.registry.RegistryNode;

/**
 * Enforcement point 3: send, at the caller node. The callee must be routable in the registry (suspended,
 * revoked and absent nodes are refused with the registry error), the caller's own configured role must
 * match the registry's, and the role policy must allow the call.
 */
public final class SendGuard {

    private SendGuard() {}

    public static RegistryNode check(RegistryClient registry, String localNodeId, String configuredRole, String calleeNodeId,
                                     boolean liveShare) throws RoleException, RegistryException {
        RegistryNode caller = registry.snapshot().node(localNodeId);
        if (caller == null) throw new RegistryException(Reason.UNKNOWN_PEER, "This node (" + localNodeId + ") is not in the registry.");
        if (!caller.roles.contains(configuredRole)) {
            throw new RoleException(Reason.NOT_PERMITTED,
                    "This node is configured as " + configuredRole + " but the registry lists it as " + caller.roleNames() + ".");
        }
        RegistryNode callee = registry.requireRoutable(calleeNodeId);
        Protocol.require().requireMayCall(caller, callee, liveShare);
        return callee;
    }
}
