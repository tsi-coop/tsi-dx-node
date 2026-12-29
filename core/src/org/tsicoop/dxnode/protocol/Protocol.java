package org.tsicoop.dxnode.protocol;

/**
 * The pack this node runs. The application that assembles the node installs it once, at start, before anything else
 * (NODE-005). Without a pack, every call that needs one fails, and peer calls are refused.
 */
public final class Protocol {

    private static volatile ProtocolPack pack;

    private Protocol() {}

    public static void install(ProtocolPack installed) { pack = installed; }

    public static boolean installed() { return pack != null; }

    /** The installed pack's code for a reason; with no pack, the reason's own name. */
    public static String code(Reason reason) {
        ProtocolPack current = pack;
        return current == null ? reason.name() : current.errorCode(reason);
    }

    public static ProtocolPack require() {
        ProtocolPack current = pack;
        if (current == null) throw new IllegalStateException("No protocol pack is installed.");
        return current;
    }
}
