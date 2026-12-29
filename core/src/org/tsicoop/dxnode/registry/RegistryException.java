package org.tsicoop.dxnode.registry;

import org.tsicoop.dxnode.protocol.Reason;
import org.tsicoop.dxnode.protocol.Protocol;
/**
 * A registry refusal. {@link #code()} is the node's finer code; {@link #standardCode()} is the
 * protocol's wire code for it (spec 5.4), which the pack supplies.
 */
public class RegistryException extends Exception {

    // Reasons a snapshot is refused (recorded in refresh events, never returned to a caller of a service).
    public static final String SNAPSHOT_SIGNATURE = "SNAPSHOT_SIGNATURE";
    public static final String SNAPSHOT_EXPIRED = "SNAPSHOT_EXPIRED";
    public static final String SNAPSHOT_STALE = "SNAPSHOT_STALE";
    public static final String SNAPSHOT_ENVIRONMENT = "SNAPSHOT_ENVIRONMENT";
    public static final String SNAPSHOT_INVALID = "SNAPSHOT_INVALID";
    public static final String SOURCE_UNREACHABLE = "SOURCE_UNREACHABLE";

    private final String code;

    public RegistryException(String code, String message) {
        super(code + ": " + message);
        this.code = code;
    }

    /** A call-time refusal: the node may not route to this peer, or has no registry to route by. */
    public RegistryException(Reason reason, String message) { this(Protocol.code(reason), message); }

    public String code() { return code; }

    /** The wire code; null for the reasons a snapshot is refused, which have none. */
    public String standardCode() { return Protocol.installed() ? Protocol.require().standardCode(code) : null; }
}
