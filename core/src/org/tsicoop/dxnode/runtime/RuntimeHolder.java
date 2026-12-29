package org.tsicoop.dxnode.runtime;

import org.tsicoop.dxnode.protocol.Reason;
import org.tsicoop.dxnode.registry.RegistryException;

/** The one {@link NodeRuntime} of this process. With none installed the node has no trust source, so every gate refuses. */
public final class RuntimeHolder {

    private static volatile NodeRuntime current;
    private static volatile String peerScheme = "https";

    private RuntimeHolder() {}

    public static void install(NodeRuntime r, String scheme) { current = r; peerScheme = scheme; }

    public static void clear() { current = null; peerScheme = "https"; }

    public static NodeRuntime require() throws RegistryException {
        NodeRuntime r = current;
        if (r == null) throw new RegistryException(Reason.REGISTRY_UNAVAILABLE, "The node has no registry configured.");
        return r;
    }

    /** Base URL of a peer from its registry fqdn (a host, optionally with a port). */
    public static String peerBaseUrl(String fqdn) { return peerScheme + "://" + fqdn; }
}
