package org.tsicoop.dxnode.app;

import org.tsicoop.dxnode.demo.DemoPack;
import org.tsicoop.dxnode.dpdp.DpdpPack;
import org.tsicoop.dxnode.protocol.ProtocolPack;

import java.util.Map;

/** The packs compiled into this node (NODE-006) and the settings that choose one. */
public final class Packs {

    private Packs() {}

    /**
     * {@code TSI_DX_NODE_PROTOCOL} names the pack; unset means {@code dpdp} (NODE-020).
     * {@code TSI_DX_NODE_PROTOCOL_VERSION} states one version, or two during a migration; unset means the pack's default.
     *
     * @throws IllegalStateException for an unknown protocol or a version the pack does not contain (NODE-027)
     */
    public static ProtocolPack select(Map<String, String> env) {
        String name = value(env, "TSI_DX_NODE_PROTOCOL", "dpdp");
        ProtocolPack pack;
        switch (name) {
            case "dpdp": pack = new DpdpPack(); break;
            case "demo": pack = new DemoPack(); break;
            default: throw new IllegalStateException("TSI_DX_NODE_PROTOCOL must be dpdp or demo, not '" + name + "'.");
        }
        String stated = value(env, "TSI_DX_NODE_PROTOCOL_VERSION", pack.versions().get(0));
        String[] versions = stated.split(",", -1);
        if (versions.length > 2) throw new IllegalStateException("TSI_DX_NODE_PROTOCOL_VERSION takes one or two versions.");
        for (String version : versions) {
            if (!pack.versions().contains(version.trim())) {
                throw new IllegalStateException("The " + name + " protocol in this node has versions " + pack.versions()
                        + ", not '" + version.trim() + "'.");
            }
        }
        return pack;
    }

    private static String value(Map<String, String> env, String name, String unset) {
        String set = env.get(name);
        return set == null || set.trim().isEmpty() ? unset : set.trim();
    }
}
