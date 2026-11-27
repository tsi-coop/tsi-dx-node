package org.tsicoop.dxnode.registry;

/**
 * A registry refusal. {@link #code()} is the node's finer code; {@link #standardCode()} is the
 * closed-set protocol code it maps onto (spec 5.4). The final mapping table comes from the spec author.
 */
public class RegistryException extends Exception {

    public static final String UNKNOWN_CM = "ERR_UNKNOWN_CM";
    public static final String CM_SUSPENDED = "ERR_CM_SUSPENDED";
    public static final String REGISTRY_EXPIRED = "ERR_REGISTRY_EXPIRED";
    public static final String REGISTRY_UNAVAILABLE = "ERR_REGISTRY_UNAVAILABLE";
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

    public String code() { return code; }

    /** Every call-time registry refusal maps onto ERR_CM_NOT_REGISTERED; snapshot reasons have no wire code. */
    public String standardCode() {
        switch (code) {
            case UNKNOWN_CM: case CM_SUSPENDED: case REGISTRY_EXPIRED: case REGISTRY_UNAVAILABLE:
                return "ERR_CM_NOT_REGISTERED";
            default:
                return null;
        }
    }
}
