package org.tsicoop.dxnode.registry;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** A verified registry snapshot. Only {@link SnapshotVerifier} creates one, so holding one means every rule passed. */
public final class RegistrySnapshot {

    public final String issuer;
    public final Instant issuedAt;
    public final Instant validUntil;
    public final long seq;
    public final String environment;
    private final Map<String, RegistryNode> byNodeId = new LinkedHashMap<>();

    RegistrySnapshot(String issuer, Instant issuedAt, Instant validUntil, long seq, String environment, List<RegistryNode> nodes) {
        this.issuer = issuer; this.issuedAt = issuedAt; this.validUntil = validUntil; this.seq = seq; this.environment = environment;
        for (RegistryNode n : nodes) byNodeId.put(n.nodeId, n);
    }

    public RegistryNode node(String nodeId) { return byNodeId.get(nodeId); }

    public List<RegistryNode> nodes() { return Collections.unmodifiableList(new java.util.ArrayList<>(byNodeId.values())); }

    /** The CM node with this cm_id, or null. */
    public RegistryNode cmByCmId(String cmId) {
        for (RegistryNode n : byNodeId.values()) if (n.role == RegistryNode.Role.CM && cmId.equals(n.cmId)) return n;
        return null;
    }
}
