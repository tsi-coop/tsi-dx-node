package org.tsicoop.dxnode.runtime;

import org.tsicoop.dxnode.registry.RegistryClient;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;

/**
 * Runtime settings, read from the environment. A node with no registry file, trust root or profile directory
 * has no way to trust anyone, so it runs with every peer call refused (fail closed).
 *
 *   TSI_DX_NODE_MODE                   test | production (required; no default)
 *   TSI_DX_NODE_REGISTRY_FILE          path of the signed registry snapshot (phase 1 source)
 *   TSI_DX_NODE_REGISTRY_TRUST_ROOT    path of a JWKS file holding the registry signer's public key(s)
 *   TSI_DX_NODE_PROFILE_DIR            directory laid out as {@code <profile_version>/<role>.json}
 *   TSI_DX_NODE_REGISTRY_POLL_SECONDS  how often to check whether a refresh is due (default 60)
 *   TSI_DX_NODE_PEER_SCHEME            https (default) | http; http is accepted only in test mode
 */
public final class NodeRuntimeConfig {

    public final RegistryClient.Mode mode;
    public final Path registryFile, trustRootFile, profileDir;
    public final int pollSeconds;
    public final String peerScheme;

    public NodeRuntimeConfig(RegistryClient.Mode mode, Path registryFile, Path trustRootFile, Path profileDir, int pollSeconds, String peerScheme) {
        this.mode = mode; this.registryFile = registryFile; this.trustRootFile = trustRootFile; this.profileDir = profileDir;
        this.pollSeconds = pollSeconds; this.peerScheme = peerScheme;
    }

    /** Returns null when the registry, trust root or profile directory is not configured. Throws on an invalid value. */
    public static NodeRuntimeConfig fromEnv(Map<String, String> env) {
        String file = env.get("TSI_DX_NODE_REGISTRY_FILE"), root = env.get("TSI_DX_NODE_REGISTRY_TRUST_ROOT"), prof = env.get("TSI_DX_NODE_PROFILE_DIR");
        if (blank(file) || blank(root) || blank(prof)) return null;
        String m = env.get("TSI_DX_NODE_MODE");
        if (blank(m)) throw new IllegalStateException("TSI_DX_NODE_MODE must be set to test or production.");
        RegistryClient.Mode mode;
        switch (m.trim().toLowerCase()) {
            case "test": mode = RegistryClient.Mode.TEST; break;
            case "production": mode = RegistryClient.Mode.PRODUCTION; break;
            default: throw new IllegalStateException("TSI_DX_NODE_MODE must be test or production, not '" + m + "'.");
        }
        String scheme = blank(env.get("TSI_DX_NODE_PEER_SCHEME")) ? "https" : env.get("TSI_DX_NODE_PEER_SCHEME").trim().toLowerCase();
        if (!scheme.equals("https") && !scheme.equals("http")) throw new IllegalStateException("TSI_DX_NODE_PEER_SCHEME must be https or http.");
        if (scheme.equals("http") && mode != RegistryClient.Mode.TEST) throw new IllegalStateException("http between peers is allowed only in test mode.");
        int poll = blank(env.get("TSI_DX_NODE_REGISTRY_POLL_SECONDS")) ? 60 : Integer.parseInt(env.get("TSI_DX_NODE_REGISTRY_POLL_SECONDS").trim());
        return new NodeRuntimeConfig(mode, Paths.get(file), Paths.get(root), Paths.get(prof), poll, scheme);
    }

    private static boolean blank(String s) { return s == null || s.trim().isEmpty(); }
}
