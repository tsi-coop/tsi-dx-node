package org.tsicoop.dxnode.role;

/** The node's own role: parsed at initialisation, read from {@code node_config}, never changed. */
public final class NodeRoles {

    private NodeRoles() {}

    /** Parses an init parameter. A role is mandatory; there is no default and no legacy value. */
    public static Role parse(String value) {
        if (value == null || value.trim().isEmpty()) throw new IllegalArgumentException("node_role is required (CM, DF or DP).");
        switch (value.trim()) {
            case "CM": return Role.CM;
            case "DF": return Role.DF;
            case "DP": return Role.DP;
            default: throw new IllegalArgumentException("node_role must be CM, DF or DP, not '" + value + "'.");
        }
    }

    /** This node's configured role, or null when the node is not initialised yet. */
    public static Role current() throws Exception {
        String configured = ConfiguredRole.current();
        return configured == null ? null : Role.valueOf(configured);
    }
}
