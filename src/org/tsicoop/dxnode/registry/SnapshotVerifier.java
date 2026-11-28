package org.tsicoop.dxnode.registry;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.tsicoop.dxnode.artefact.ArtefactException;
import org.tsicoop.dxnode.artefact.Jwk;
import org.tsicoop.dxnode.artefact.Jws;
import org.tsicoop.dxnode.artefact.KeyResolver;
import org.tsicoop.dxnode.framework.NodeClock;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.tsicoop.dxnode.registry.RegistryException.*;

/**
 * Applies the verifier rules of spec 10.4 to a compact registry JWS. A snapshot that fails any rule is
 * refused as a whole. The signer key is pinned by the caller (the trust root); no other signer is accepted.
 */
public final class SnapshotVerifier {

    /** A synthetic (test) artefact key id starts with this and appears only in a snapshot with environment "test". */
    public static final String TEST_KEY_PREFIX = "test-";

    public static final String TYP = "dpdp-registry+jwt";
    public static final Duration MAX_VALIDITY = Duration.ofHours(24);

    private static final ObjectMapper M = new ObjectMapper();
    private static final Set<String> NODE_FIELDS = Set.of("node_id", "role", "fqdn", "status", "transport_public_key",
            "artefact_jwks", "profile_versions", "cm_id", "domain", "intermediary_cm_id", "declared_processors",
            "successor_cm_id", "jwks_uri");

    private final KeyResolver trustRoot;

    public SnapshotVerifier(KeyResolver trustRoot) { this.trustRoot = trustRoot; }

    /**
     * @param heldSeq     sequence number of the snapshot currently held, or null
     * @param environment {@code "test"} or {@code "production"}: the node's mode
     */
    public RegistrySnapshot verify(String compact, Long heldSeq, String environment) throws RegistryException {
        // Rules 1 and 2: signature with the pinned key, typ and alg.
        Jws.Verified v;
        try {
            v = Jws.verify(compact, trustRoot);
        } catch (ArtefactException e) {
            throw new RegistryException(SNAPSHOT_SIGNATURE, e.getMessage());
        }
        if (!TYP.equals(v.typ())) throw new RegistryException(SNAPSHOT_SIGNATURE, "typ must be " + TYP);
        JsonNode p = v.payload;

        String iss = reqText(p, "iss");
        long iat = reqLong(p, "iat"), validUntil = reqLong(p, "valid_until"), seq = reqLong(p, "seq");
        String env = reqText(p, "environment");
        if (seq < 1) throw invalid("seq must be at least 1.");
        if (!"test".equals(env) && !"production".equals(env)) throw invalid("environment must be test or production.");
        JsonNode entries = req(p, "entries"), nodes = req(p, "nodes");
        if (!entries.isArray() || !nodes.isArray()) throw invalid("entries and nodes must be arrays.");

        // Rule 3: validity window and the 24 h cap.
        Instant now = NodeClock.now();
        Instant iatT = Instant.ofEpochSecond(iat), untilT = Instant.ofEpochSecond(validUntil);
        if (!untilT.isAfter(iatT)) throw invalid("valid_until must be later than iat.");
        if (Duration.between(iatT, untilT).compareTo(MAX_VALIDITY) > 0) throw invalid("valid_until - iat exceeds 24 hours.");
        if (iatT.isAfter(now)) throw new RegistryException(SNAPSHOT_EXPIRED, "iat is in the future.");
        if (now.isAfter(untilT)) throw new RegistryException(SNAPSHOT_EXPIRED, "Snapshot is past valid_until.");

        // Rule 4: strictly increasing sequence.
        if (heldSeq != null && seq <= heldSeq) throw new RegistryException(SNAPSHOT_STALE, "seq " + seq + " is not greater than held " + heldSeq + ".");

        // Rule 5: environment matches the node's mode.
        if (!env.equals(environment)) throw new RegistryException(SNAPSHOT_ENVIRONMENT, "Snapshot is for " + env + ", node is in " + environment + " mode.");

        // Rules 6 to 9 (and field shape) per node.
        List<RegistryNode> parsed = new ArrayList<>();
        Set<String> nodeIds = new HashSet<>(), cmIds = new HashSet<>(), domains = new HashSet<>();
        for (JsonNode n : nodes) parsed.add(parseNode(n, env));
        for (RegistryNode n : parsed) {
            if (!nodeIds.add(n.nodeId)) throw invalid("Duplicate node_id " + n.nodeId + ".");                       // rule 6
            if (n.role == RegistryNode.Role.CM) {
                if (!cmIds.add(n.cmId)) throw invalid("Duplicate cm_id " + n.cmId + ".");
                if (!domains.add(n.domain)) throw invalid("Duplicate domain " + n.domain + ".");
            }
        }
        Map<String, RegistryNode> cmByCmId = new HashMap<>(), byId = new HashMap<>();
        for (RegistryNode n : parsed) { byId.put(n.nodeId, n); if (n.role == RegistryNode.Role.CM) cmByCmId.put(n.cmId, n); }
        for (RegistryNode n : parsed) {
            if (n.intermediaryCmId != null && !cmByCmId.containsKey(n.intermediaryCmId))                              // rule 8
                throw invalid(n.nodeId + ": intermediary_cm_id names no CM node.");
            for (String dp : n.declaredProcessors) {
                RegistryNode t = byId.get(dp);
                if (t == null || t.role != RegistryNode.Role.DP) throw invalid(n.nodeId + ": declared processor " + dp + " is not a DP node.");
            }
            if (n.successorCmId != null && !cmByCmId.containsKey(n.successorCmId))
                throw invalid(n.nodeId + ": successor_cm_id names no CM node.");
            if (n.successorCmId != null && n.status == RegistryNode.Status.ACTIVE)                                    // rule 9
                throw invalid(n.nodeId + ": successor_cm_id is not allowed on an ACTIVE node.");
            if (n.status == RegistryNode.Status.RETIRED && n.jwksUri == null)
                throw invalid(n.nodeId + ": jwks_uri is required on a RETIRED node.");
        }

        // Rule 10: every CM node has a matching entries[] item.
        Map<String, JsonNode> entryByCm = new HashMap<>();
        for (JsonNode e : entries) {
            if (!e.hasNonNull("cm_id")) throw invalid("entries item without cm_id.");
            entryByCm.put(e.get("cm_id").asText(), e);
        }
        for (RegistryNode n : parsed) {
            if (n.role != RegistryNode.Role.CM) continue;
            JsonNode e = entryByCm.get(n.cmId);
            if (e == null || !n.domain.equals(text(e, "domain")) || !n.status.name().equals(text(e, "status"))
                    || !java.util.Objects.equals(n.successorCmId, text(e, "successor_cm_id")))
                throw invalid(n.nodeId + ": no matching entries[] item for cm_id " + n.cmId + ".");
        }
        return new RegistrySnapshot(iss, iatT, untilT, seq, env, parsed);
    }

    // ---------------------------------------------------------------- node parsing (rule 7 and shape)

    private RegistryNode parseNode(JsonNode n, String env) throws RegistryException {
        if (!n.isObject()) throw invalid("nodes item is not an object.");
        for (Iterator<String> it = n.fieldNames(); it.hasNext(); ) {
            String f = it.next();
            if (!NODE_FIELDS.contains(f)) throw invalid("Unknown node field: " + f);
        }
        String nodeId = reqText(n, "node_id"), fqdn = reqText(n, "fqdn");
        RegistryNode.Role role = enumOf(RegistryNode.Role.class, reqText(n, "role"), "role");
        RegistryNode.Status status = enumOf(RegistryNode.Status.class, reqText(n, "status"), "status");

        JsonNode tpk = req(n, "transport_public_key");
        if (!"EC".equals(tpk.path("kty").asText()) || !"P-256".equals(tpk.path("crv").asText()))
            throw invalid(nodeId + ": transport_public_key must be an EC P-256 JWK.");
        try { Jwk.fromJwk(tpk); } catch (ArtefactException e) { throw invalid(nodeId + ": unusable transport_public_key."); }

        JsonNode jwks = req(n, "artefact_jwks");
        if (!jwks.path("keys").isArray() || jwks.get("keys").size() == 0) throw invalid(nodeId + ": artefact_jwks has no keys.");
        for (JsonNode k : jwks.get("keys")) {
            try { Jwk.fromJwk(k); } catch (ArtefactException e) { throw invalid(nodeId + ": unusable artefact key."); }
            // D9: a synthetic key is one whose id starts with "test-" in a snapshot that says environment: test. A test key
            // in a production snapshot, or a real one in a test snapshot, is refused.
            String kid = k.path("kid").asText("");
            boolean synthetic = kid.startsWith(TEST_KEY_PREFIX);
            if ("test".equals(env) && !synthetic) throw invalid(nodeId + ": artefact key '" + kid + "' in a test snapshot must have an id starting with " + TEST_KEY_PREFIX);
            if ("production".equals(env) && synthetic) throw invalid(nodeId + ": synthetic artefact key '" + kid + "' in a production snapshot.");
        }
        JsonNode pv = req(n, "profile_versions");
        if (!pv.isArray() || pv.size() == 0) throw invalid(nodeId + ": profile_versions must be a non-empty array.");
        List<String> versions = new ArrayList<>();
        for (JsonNode x : pv) versions.add(x.asText());

        String cmId = text(n, "cm_id"), domain = text(n, "domain"), inter = text(n, "intermediary_cm_id");
        List<String> processors = new ArrayList<>();
        if (n.has("declared_processors")) {
            if (!n.get("declared_processors").isArray()) throw invalid(nodeId + ": declared_processors must be an array.");
            for (JsonNode x : n.get("declared_processors")) processors.add(x.asText());
        }
        // Rule 7: role-specific fields. D6: intermediary_cm_id is required on every DF.
        if (role == RegistryNode.Role.CM) {
            if (cmId == null || domain == null) throw invalid(nodeId + ": cm_id and domain are required on a CM.");
        } else if (cmId != null || domain != null) {
            throw invalid(nodeId + ": cm_id and domain are only for a CM.");
        }
        if (role == RegistryNode.Role.DF) {
            if (inter == null) throw invalid(nodeId + ": intermediary_cm_id is required on a DF.");
        } else if (inter != null || n.has("declared_processors")) {
            throw invalid(nodeId + ": intermediary_cm_id and declared_processors are only for a DF.");
        }
        return new RegistryNode(nodeId, role, fqdn, status, tpk, jwks, versions, cmId, domain, inter, processors,
                text(n, "successor_cm_id"), text(n, "jwks_uri"));
    }

    // ---------------------------------------------------------------- helpers

    private static <E extends Enum<E>> E enumOf(Class<E> c, String v, String field) throws RegistryException {
        try { return Enum.valueOf(c, v); } catch (IllegalArgumentException e) { throw invalid("Unknown " + field + ": " + v); }
    }

    private static JsonNode req(JsonNode n, String f) throws RegistryException {
        if (!n.hasNonNull(f)) throw invalid("Missing field " + f + ".");
        return n.get(f);
    }

    private static String reqText(JsonNode n, String f) throws RegistryException {
        JsonNode x = req(n, f);
        if (!x.isTextual() || x.asText().isEmpty()) throw invalid(f + " must be a non-empty string.");
        return x.asText();
    }

    private static long reqLong(JsonNode n, String f) throws RegistryException {
        JsonNode x = req(n, f);
        if (!x.isIntegralNumber()) throw invalid(f + " must be an integer.");
        return x.asLong();
    }

    private static String text(JsonNode n, String f) { return n.hasNonNull(f) ? n.get(f).asText() : null; }

    private static RegistryException invalid(String m) { return new RegistryException(SNAPSHOT_INVALID, m); }
}
