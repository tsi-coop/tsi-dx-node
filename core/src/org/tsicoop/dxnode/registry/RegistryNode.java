package org.tsicoop.dxnode.registry;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * One participant node from a verified snapshot (spec 10.3). Immutable. It holds what every protocol needs; the roles are
 * names the pack defines, and the pack's other fields are read through its own view of {@link #field} (NODE-033).
 */
public final class RegistryNode {

    public enum Status { ACTIVE, RETIRING, SUSPENDED, REVOKED, RETIRED }

    public final String nodeId;
    public final Set<String> roles;
    public final String fqdn;
    public final Status status;
    public final JsonNode transportPublicKey;
    public final JsonNode artefactJwks;
    public final List<String> profileVersions;
    public final String jwksUri;
    private final Map<String, JsonNode> fields;

    RegistryNode(String nodeId, Set<String> roles, String fqdn, Status status, JsonNode transportPublicKey, JsonNode artefactJwks,
                 List<String> profileVersions, String jwksUri, Map<String, JsonNode> fields) {
        this.nodeId = nodeId; this.roles = Collections.unmodifiableSet(new LinkedHashSet<>(roles)); this.fqdn = fqdn;
        this.status = status; this.transportPublicKey = transportPublicKey; this.artefactJwks = artefactJwks;
        this.profileVersions = profileVersions; this.jwksUri = jwksUri; this.fields = new LinkedHashMap<>(fields);
    }

    /** A protocol's own field as it was in the snapshot, or null when the entry does not have it. A copy. */
    public JsonNode field(String name) {
        JsonNode value = fields.get(name);
        return value == null ? null : value.deepCopy();
    }

    /** The role names as text, for messages. */
    public String roleNames() { return String.join(",", roles); }

    /** True when peers may route to this node: ACTIVE or RETIRING (CON-005, DIR-005). */
    public boolean routable() { return status == Status.ACTIVE || status == Status.RETIRING; }
}
