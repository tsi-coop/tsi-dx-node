package org.tsicoop.dxnode.dpdp;

import com.fasterxml.jackson.databind.JsonNode;
import org.tsicoop.dxnode.registry.RegistryException;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.role.Role;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** The DPDP part of the registry rules (spec 10.4): the fields beyond the common ones, and rules 7 to 10. */
final class DpdpRegistry {

    static final String TYP = "dpdp-registry+jwt";
    static final Set<String> NODE_FIELDS = Set.of("role", "cm_id", "domain", "intermediary_cm_id", "declared_processors",
            "successor_cm_id");

    private DpdpRegistry() {}

    static Set<String> roles(JsonNode node) throws RegistryException {
        JsonNode x = node.get("role");
        if (x == null || x.isNull()) throw invalid("Missing field role.");
        if (!x.isTextual() || x.asText().isEmpty()) throw invalid("role must be a non-empty string.");
        try { return Set.of(Role.valueOf(x.asText()).name()); }
        catch (IllegalArgumentException e) { throw invalid("Unknown role: " + x.asText()); }
    }

    /** Rule 7: the fields each role must and must not have. D6: intermediary_cm_id is required on every DF. */
    static void checkNode(RegistryNode n, JsonNode raw) throws RegistryException {
        if (raw.has("declared_processors") && !raw.get("declared_processors").isArray())
            throw invalid(n.nodeId + ": declared_processors must be an array.");
        DpdpNode d = DpdpNode.of(n);
        if (d.role == Role.CM) {
            if (d.cmId == null || d.domain == null) throw invalid(n.nodeId + ": cm_id and domain are required on a CM.");
        } else if (d.cmId != null || d.domain != null) {
            throw invalid(n.nodeId + ": cm_id and domain are only for a CM.");
        }
        if (d.role == Role.DF) {
            if (d.intermediaryCmId == null) throw invalid(n.nodeId + ": intermediary_cm_id is required on a DF.");
        } else if (d.intermediaryCmId != null || raw.has("declared_processors")) {
            throw invalid(n.nodeId + ": intermediary_cm_id and declared_processors are only for a DF.");
        }
    }

    static void checkNodes(List<RegistryNode> nodes, JsonNode payload) throws RegistryException {
        Set<String> cmIds = new HashSet<>(), domains = new HashSet<>();
        for (RegistryNode n : nodes) {
            DpdpNode d = DpdpNode.of(n);
            if (d.role == Role.CM) {
                if (!cmIds.add(d.cmId)) throw invalid("Duplicate cm_id " + d.cmId + ".");
                if (!domains.add(d.domain)) throw invalid("Duplicate domain " + d.domain + ".");
            }
        }
        Map<String, RegistryNode> cmByCmId = new HashMap<>(), byId = new HashMap<>();
        for (RegistryNode n : nodes) {
            byId.put(n.nodeId, n);
            DpdpNode d = DpdpNode.of(n);
            if (d.role == Role.CM) cmByCmId.put(d.cmId, n);
        }
        for (RegistryNode n : nodes) {
            DpdpNode d = DpdpNode.of(n);
            if (d.intermediaryCmId != null && !cmByCmId.containsKey(d.intermediaryCmId))                             // rule 8
                throw invalid(n.nodeId + ": intermediary_cm_id names no CM node.");
            for (String dp : d.declaredProcessors) {
                RegistryNode t = byId.get(dp);
                if (t == null || !t.roles.contains(Role.DP.name())) throw invalid(n.nodeId + ": declared processor " + dp + " is not a DP node.");
            }
            if (d.successorCmId != null && !cmByCmId.containsKey(d.successorCmId))
                throw invalid(n.nodeId + ": successor_cm_id names no CM node.");
            if (d.successorCmId != null && n.status == RegistryNode.Status.ACTIVE)                                    // rule 9
                throw invalid(n.nodeId + ": successor_cm_id is not allowed on an ACTIVE node.");
            if (n.status == RegistryNode.Status.RETIRED && n.jwksUri == null)
                throw invalid(n.nodeId + ": jwks_uri is required on a RETIRED node.");
        }

        // Rule 10: every CM node has a matching entries[] item.
        Map<String, JsonNode> entryByCm = new HashMap<>();
        for (JsonNode e : payload.get("entries")) {
            if (!e.hasNonNull("cm_id")) throw invalid("entries item without cm_id.");
            entryByCm.put(e.get("cm_id").asText(), e);
        }
        for (RegistryNode n : nodes) {
            DpdpNode d = DpdpNode.of(n);
            if (d.role != Role.CM) continue;
            JsonNode e = entryByCm.get(d.cmId);
            if (e == null || !d.domain.equals(text(e, "domain")) || !n.status.name().equals(text(e, "status"))
                    || !Objects.equals(d.successorCmId, text(e, "successor_cm_id")))
                throw invalid(n.nodeId + ": no matching entries[] item for cm_id " + d.cmId + ".");
        }
    }

    private static String text(JsonNode n, String f) { return n.hasNonNull(f) ? n.get(f).asText() : null; }

    private static RegistryException invalid(String m) { return new RegistryException(RegistryException.SNAPSHOT_INVALID, m); }
}
