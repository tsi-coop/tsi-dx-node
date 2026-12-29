package org.tsicoop.dxnode.role;

import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.registry.RegistryNode.Role;

/**
 * Who may call whom (spec 5.1), decided from registry entries only. Roles and relationships are taken
 * from the registry, never from anything the caller says about itself.
 *
 *   CM: other CMs; a fiduciary whose intermediary_cm_id is this CM's cm_id (its callback services). Never a processor.
 *   DF: its own intermediary CM; its declared processors; another fiduciary only under a live share artefact.
 *       Never another CM.
 *   DP: the fiduciaries that declare it. Never a CM, never another processor.
 */
public final class RolePolicy {

    private RolePolicy() {}

    /**
     * @param liveShare true when a live share artefact covers a fiduciary-to-fiduciary call (SHR-002).
     *                  Share artefacts are not implemented in phase 1, so callers pass false and such calls are refused.
     */
    public static void requireMayCall(RegistryNode caller, RegistryNode callee, boolean liveShare) throws RoleException {
        switch (caller.role) {
            case CM:
                if (callee.role == Role.CM) return;
                if (callee.role == Role.DF && caller.cmId.equals(callee.intermediaryCmId)) return;
                break;
            case DF:
                if (callee.role == Role.CM && callee.cmId.equals(caller.intermediaryCmId)) return;
                if (callee.role == Role.DP) return;      // any registered processor; the data contract, not a list, decides what it may receive
                if (callee.role == Role.DF) {
                    if (liveShare) return;
                    throw new RoleException(RoleException.SHARE_NOT_CONSENTED,
                            caller.nodeId + " may call another fiduciary only under a live share artefact.");
                }
                break;
            case DP:
                if (callee.role == Role.DF && callee.declaredProcessors.contains(caller.nodeId)) return;
                break;
        }
        throw new RoleException(RoleException.ROLE_NOT_PERMITTED,
                caller.role + " " + caller.nodeId + " may not call " + callee.role + " " + callee.nodeId + ".");
    }
}
