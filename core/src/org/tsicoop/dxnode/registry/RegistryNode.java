package org.tsicoop.dxnode.registry;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.List;

/** One participant node from a verified snapshot (spec 10.3). Immutable. */
public final class RegistryNode {

    public enum Role { CM, DF, DP }
    public enum Status { ACTIVE, RETIRING, SUSPENDED, REVOKED, RETIRED }

    public final String nodeId;
    public final Role role;
    public final String fqdn;
    public final Status status;
    public final JsonNode transportPublicKey;
    public final JsonNode artefactJwks;
    public final List<String> profileVersions;
    public final String cmId;                 // CM only
    public final String domain;               // CM only
    public final String intermediaryCmId;     // DF only
    public final List<String> declaredProcessors;   // DF only, may be empty
    public final String successorCmId;
    public final String jwksUri;

    RegistryNode(String nodeId, Role role, String fqdn, Status status, JsonNode transportPublicKey, JsonNode artefactJwks,
                 List<String> profileVersions, String cmId, String domain, String intermediaryCmId,
                 List<String> declaredProcessors, String successorCmId, String jwksUri) {
        this.nodeId = nodeId; this.role = role; this.fqdn = fqdn; this.status = status;
        this.transportPublicKey = transportPublicKey; this.artefactJwks = artefactJwks;
        this.profileVersions = profileVersions; this.cmId = cmId; this.domain = domain;
        this.intermediaryCmId = intermediaryCmId; this.declaredProcessors = declaredProcessors;
        this.successorCmId = successorCmId; this.jwksUri = jwksUri;
    }

    /** True when peers may route to this node: ACTIVE or RETIRING (CON-005, DIR-005). */
    public boolean routable() { return status == Status.ACTIVE || status == Status.RETIRING; }
}
