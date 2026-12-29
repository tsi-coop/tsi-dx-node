package org.tsicoop.dxnode.registry;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.tsicoop.dxnode.artefact.ArtefactException;
import org.tsicoop.dxnode.artefact.Jwk;
import org.tsicoop.dxnode.artefact.Jws;
import org.tsicoop.dxnode.artefact.KeyResolver;
import org.tsicoop.dxnode.framework.NodeClock;
import org.tsicoop.dxnode.protocol.Protocol;
import org.tsicoop.dxnode.protocol.ProtocolPack;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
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

    public static final Duration MAX_VALIDITY = Duration.ofHours(24);

    private static final ObjectMapper M = new ObjectMapper();
    /** The fields every protocol's entries have; the pack names the rest (NODE-030, NODE-031). */
    private static final Set<String> COMMON_FIELDS = Set.of("node_id", "fqdn", "status", "transport_public_key",
            "artefact_jwks", "profile_versions", "jwks_uri");

    private final KeyResolver trustRoot;

    public SnapshotVerifier(KeyResolver trustRoot) { this.trustRoot = trustRoot; }

    /**
     * @param heldSeq     sequence number of the snapshot currently held, or null
     * @param environment {@code "test"} or {@code "production"}: the node's mode
     */
    public RegistrySnapshot verify(String compact, Long heldSeq, String environment) throws RegistryException {
        ProtocolPack pack = Protocol.require();
        // Rules 1 and 2: signature with the pinned key, typ and alg.
        Jws.Verified v;
        try {
            v = Jws.verify(compact, trustRoot);
        } catch (ArtefactException e) {
            throw new RegistryException(SNAPSHOT_SIGNATURE, e.getMessage());
        }
        if (!pack.registryType().equals(v.typ())) throw new RegistryException(SNAPSHOT_SIGNATURE, "typ must be " + pack.registryType());
        JsonNode p = v.payload;

        String iss = reqText(p, "iss");
        long iat = reqLong(p, "iat"), validUntil = reqLong(p, "valid_until"), seq = reqLong(p, "seq");
        String env = reqText(p, "environment");
        if (seq < 1) throw invalid("seq must be at least 1.");
        if (!"test".equals(env) && !"production".equals(env)) throw invalid("environment must be test or production.");
        List<String> lists = new ArrayList<>(pack.registryLists());
        lists.add("nodes");
        for (String name : lists) req(p, name);
        for (String name : lists) if (!p.get(name).isArray()) throw invalid(String.join(" and ", lists) + " must be arrays.");
        JsonNode nodes = p.get("nodes");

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

        // Field shape and rule 6 here; the pack applies the rules about its own roles and fields.
        List<RegistryNode> parsed = new ArrayList<>();
        Set<String> nodeIds = new HashSet<>();
        for (JsonNode n : nodes) parsed.add(parseNode(pack, n, env));
        for (RegistryNode n : parsed) {
            if (!nodeIds.add(n.nodeId)) throw invalid("Duplicate node_id " + n.nodeId + ".");                       // rule 6
        }
        pack.checkRegistryNodes(parsed, p);
        return new RegistrySnapshot(iss, iatT, untilT, seq, env, parsed);
    }

    // ---------------------------------------------------------------- node parsing (rule 7 and shape)

    private RegistryNode parseNode(ProtocolPack pack, JsonNode n, String env) throws RegistryException {
        if (!n.isObject()) throw invalid("nodes item is not an object.");
        for (Iterator<String> it = n.fieldNames(); it.hasNext(); ) {
            String f = it.next();
            if (!COMMON_FIELDS.contains(f) && !pack.registryNodeFields().contains(f)) throw invalid("Unknown node field: " + f);
        }
        String nodeId = reqText(n, "node_id"), fqdn = reqText(n, "fqdn");
        Set<String> roles = pack.registryRoles(n);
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

        Map<String, JsonNode> own = new LinkedHashMap<>();
        for (String f : pack.registryNodeFields()) if (n.has(f)) own.put(f, n.get(f));
        RegistryNode node = new RegistryNode(nodeId, roles, fqdn, status, tpk, jwks, versions, text(n, "jwks_uri"), own);
        pack.checkRegistryNode(node, n);
        return node;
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
