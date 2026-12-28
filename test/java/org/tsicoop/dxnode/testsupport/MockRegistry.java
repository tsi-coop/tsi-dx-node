package org.tsicoop.dxnode.testsupport;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.tsicoop.dxnode.artefact.ArtefactException;
import org.tsicoop.dxnode.artefact.ArtefactKeyStore;
import org.tsicoop.dxnode.artefact.Jwk;
import org.tsicoop.dxnode.artefact.Jws;
import org.tsicoop.dxnode.artefact.KeyResolver;
import org.tsicoop.dxnode.registry.FileSnapshotSource;
import org.tsicoop.dxnode.registry.RegistryClient;
import org.tsicoop.dxnode.registry.SnapshotSource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * Test fixture (test scope only): builds signed registry snapshots in memory, with full control.
 * Not the registry used in conformance; a node that passes with the mock must still pass against that one.
 *
 * It signs with its own test trust root (default EdDSA), keeps node keys whose artefact key ids start with
 * "test-" (spec D9), serves the snapshot from a file, and can inject every fault the unit tests need.
 */
public final class MockRegistry {

    public static final String SIGNER_KID = "registry-test-1";
    public static final String CM_A = "IN-DPB-CM-0014", CM_B = "IN-DPB-CM-0029", CM_C = "IN-DPB-CM-0031";

    private static final ObjectMapper M = new ObjectMapper();

    private static final class Spec {
        String nodeId, role, status = "ACTIVE", fqdn, cmId, domain, intermediary, successor, jwksUri;
        List<String> processors;
        List<String> versions = List.of("1");
        KeyPair transport;
        java.security.PublicKey realTransportKey;   // when a real node's identity key must be listed
        ArtefactKeyStore artefactKeys = new ArtefactKeyStore();
    }

    private final MutableClock clock;
    private final Path file;
    private final String alg;
    private ArtefactKeyStore signer = new ArtefactKeyStore();
    private final Map<String, Spec> nodes = new LinkedHashMap<>();
    private long seq = 0;
    private String environment = "test";
    private Duration validity = Duration.ofHours(6);
    private boolean unreachable = false;

    public MockRegistry(MutableClock clock, Path dir) { this(clock, dir, Jws.EDDSA); }

    public MockRegistry(MutableClock clock, Path dir, String signerAlg) {
        this.clock = clock;
        this.file = dir.resolve("registry-" + System.nanoTime() + ".jws");
        this.alg = signerAlg;
        try { signer.generate(alg, SIGNER_KID); } catch (ArtefactException e) { throw new IllegalStateException(e); }
    }

    /** Signs with a trust root that is kept between runs, so running nodes that pinned it accept the next snapshot. */
    public MockRegistry signer(ArtefactKeyStore.Persistence kept) {
        try {
            signer = new ArtefactKeyStore(kept);
            if (signer.resolve(SIGNER_KID) == null) signer.generate(alg, SIGNER_KID);
        } catch (ArtefactException e) { throw new IllegalStateException(e); }
        return this;
    }

    // ------------------------------------------------------------- entries

    public MockRegistry cm(String nodeId, String cmId, String domain) {
        Spec s = spec(nodeId, "CM"); s.cmId = cmId; s.domain = domain; return this;
    }

    public MockRegistry df(String nodeId, String intermediaryCmId, String... processors) {
        Spec s = spec(nodeId, "DF"); s.intermediary = intermediaryCmId; s.processors = List.of(processors); return this;
    }

    public MockRegistry dp(String nodeId) { spec(nodeId, "DP"); return this; }

    private Spec spec(String nodeId, String role) {
        Spec s = new Spec();
        s.nodeId = nodeId; s.role = role; s.fqdn = "node." + nodeId + ".example.test";
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            s.transport = g.generateKeyPair();
            s.artefactKeys.generate(Jws.EDDSA, "test-" + nodeId + "-1");
        } catch (Exception e) { throw new IllegalStateException(e); }
        nodes.put(nodeId, s);
        return s;
    }

    /** Sets the profile versions a node lists in its registry entry (default: version 1 only). */
    public MockRegistry versions(String nodeId, String... versions) { nodes.get(nodeId).versions = List.of(versions); return this; }

    public MockRegistry suspend(String nodeId) { nodes.get(nodeId).status = "SUSPENDED"; return this; }
    public MockRegistry revoke(String nodeId) { nodes.get(nodeId).status = "REVOKED"; return this; }
    public MockRegistry retiring(String nodeId) { nodes.get(nodeId).status = "RETIRING"; return this; }
    public MockRegistry activate(String nodeId) { Spec s = nodes.get(nodeId); s.status = "ACTIVE"; s.successor = null; return this; }

    /** Marks the CM node RETIRED with the successor CM named by node id. */
    public MockRegistry retire(String nodeId, String successorNodeId) {
        Spec s = nodes.get(nodeId);
        s.status = "RETIRED"; s.successor = nodes.get(successorNodeId).cmId; s.jwksUri = "https://" + s.fqdn + "/jwks.json";
        return this;
    }

    /** Lists a real node's identity public key (EC P-256) instead of a generated one, for runs against running nodes. */
    public MockRegistry transportKey(String nodeId, java.security.PublicKey key) { nodes.get(nodeId).realTransportKey = key; return this; }

    /** The next published snapshot gets this sequence number. For re-issuing a registry that running nodes already hold. */
    public MockRegistry nextSequence(long next) { this.seq = next - 1; return this; }

    public MockRegistry fqdn(String nodeId, String fqdn) { nodes.get(nodeId).fqdn = fqdn; return this; }

    public MockRegistry removeEntry(String nodeId) { nodes.remove(nodeId); return this; }
    public MockRegistry environment(String env) { this.environment = env; return this; }
    public MockRegistry validity(Duration d) { this.validity = d; return this; }

    // ------------------------------------------------------------- standard worlds (spec 7.1)

    /** W1: two CMs (cm-a, cm-b), df-1 whose intermediary is cm-b, dp-1; all ACTIVE; profile version 1. */
    public static MockRegistry w1(MutableClock c, Path dir) {
        return new MockRegistry(c, dir).cm("cm-a", CM_A, "nidhicm.example.in").cm("cm-b", CM_B, "kavericm.example.in")
                .df("df-1", CM_B, "dp-1").dp("dp-1");
    }
    /** W2: W1 plus cm-c. */
    public static MockRegistry w2(MutableClock c, Path dir) { return w1(c, dir).cm("cm-c", CM_C, "tarangacm.example.in"); }
    /** W3: W1 with cm-a SUSPENDED. */
    public static MockRegistry w3(MutableClock c, Path dir) { return w1(c, dir).suspend("cm-a"); }
    /** W4: W2 with cm-a RETIRED and cm-c as its successor (W1 has no cm-c, and rule 8 needs the successor present). */
    public static MockRegistry w4(MutableClock c, Path dir) { return w2(c, dir).retire("cm-a", "cm-c"); }
    /** W5: W1 plus x-1, a node the registry lists as DP (a test client may claim CM). */
    public static MockRegistry w5(MutableClock c, Path dir) { return w1(c, dir).dp("x-1"); }

    // ------------------------------------------------------------- payload and publishing

    private ObjectNode payload() throws ArtefactException {
        ObjectNode p = M.createObjectNode();
        long iat = clock.instant().getEpochSecond();
        p.put("iss", "https://registry.dpdp.example.test").put("iat", iat).put("valid_until", iat + validity.getSeconds())
         .put("seq", seq).put("environment", environment);
        ArrayNode entries = p.putArray("entries"), arr = p.putArray("nodes");
        for (Spec s : nodes.values()) {
            ObjectNode n = M.createObjectNode();
            n.put("node_id", s.nodeId).put("role", s.role).put("fqdn", s.fqdn).put("status", s.status);
            n.set("transport_public_key", Jwk.toJwk(s.realTransportKey != null ? s.realTransportKey : s.transport.getPublic(), "transport-" + s.nodeId).without("kid"));
            ObjectNode jwks = s.artefactKeys.publishedJwks();
            if (!"test".equals(environment))   // a production snapshot carries no synthetic ("test-") key ids (D9)
                for (com.fasterxml.jackson.databind.JsonNode k : jwks.get("keys")) ((ObjectNode) k).put("kid", k.get("kid").asText().replaceFirst("^test-", "prod-"));
            n.set("artefact_jwks", jwks);
            ArrayNode pv = n.putArray("profile_versions");
            for (String v : s.versions) pv.add(v);
            if (s.cmId != null) {
                n.put("cm_id", s.cmId).put("domain", s.domain);
                if (s.successor != null) n.put("successor_cm_id", s.successor);
                if (s.jwksUri != null) n.put("jwks_uri", s.jwksUri);
                ObjectNode e = entries.addObject();
                e.put("cm_id", s.cmId).put("domain", s.domain).put("status", s.status);
                if (s.successor != null) e.put("successor_cm_id", s.successor);
            }
            if (s.intermediary != null) {
                n.put("intermediary_cm_id", s.intermediary);
                ArrayNode dps = n.putArray("declared_processors");
                for (String d : s.processors) dps.add(d);
            }
            arr.add(n);
        }
        return p;
    }

    private String write(String compact) {
        try { Files.write(file, compact.getBytes(StandardCharsets.UTF_8)); } catch (IOException e) { throw new IllegalStateException(e); }
        return compact;
    }

    private String signWith(ArtefactKeyStore key, ObjectNode p) {
        try { return write(key.sign(SIGNER_KID, "dpdp-registry+jwt", p)); } catch (ArtefactException e) { throw new IllegalStateException(e); }
    }

    /** Issues the next snapshot (sequence number increases) and writes it to the registry file. */
    public String publish() { return publishWith(p -> { }); }

    /** Like {@link #publish()}, but lets a test change the payload before it is signed (for rule-by-rule tests). */
    public String publishWith(Consumer<ObjectNode> mutate) {
        seq++;
        try {
            ObjectNode p = payload();
            mutate.accept(p);
            return signWith(signer, p);
        } catch (ArtefactException e) { throw new IllegalStateException(e); }
    }

    // ------------------------------------------------------------- faults

    public String publishBadSignature() {
        String good = publish();
        String[] p = good.split("\\.");
        char last = p[2].charAt(p[2].length() - 2);
        String sig = p[2].substring(0, p[2].length() - 2) + (last == 'A' ? 'B' : 'A') + p[2].charAt(p[2].length() - 1);
        return write(p[0] + "." + p[1] + "." + sig);
    }

    /** Signed by an unrelated key that carries the same key id. */
    public String publishWrongSigner() {
        seq++;
        ArtefactKeyStore other = new ArtefactKeyStore();
        try { other.generate(alg, SIGNER_KID); return signWith(other, payload()); } catch (ArtefactException e) { throw new IllegalStateException(e); }
    }

    /** A snapshot already past valid_until at the current clock. */
    public String publishExpired() {
        Duration saved = validity;
        seq++;
        try {
            ObjectNode p = payload();
            long now = clock.instant().getEpochSecond();
            p.put("iat", now - 7200).put("valid_until", now - 3600);
            return signWith(signer, p);
        } catch (ArtefactException e) { throw new IllegalStateException(e); } finally { validity = saved; }
    }

    /** Re-issues with the sequence number lowered by one (older than the last published). */
    public String publishOutOfOrderSequence() {
        long last = seq;
        seq = last - 2;
        String jws = publishWith(p -> { });     // carries seq = last - 1
        seq = last;
        return jws;
    }

    /** Signed, but missing required fields. */
    public String publishMalformed() { return publishWith(p -> p.remove("nodes")); }

    public void writeGarbage() { write("this-is-not-a-jws"); }

    public MockRegistry makeUnreachable() { unreachable = true; return this; }
    public MockRegistry restoreReachable() { unreachable = false; return this; }

    // ------------------------------------------------------------- wiring

    public KeyResolver trustRoot() { return signer; }
    /** The signer's public key as a JWKS, in the form the node's trust-root file holds. */
    public com.fasterxml.jackson.databind.JsonNode trustRootJwks() { try { return signer.publishedJwks(); } catch (ArtefactException e) { throw new IllegalStateException(e); } }
    public Path file() { return file; }
    public long seq() { return seq; }

    public SnapshotSource source() {
        SnapshotSource f = new FileSnapshotSource(file);
        return () -> { if (unreachable) throw new IOException("registry unreachable (mock)"); return f.fetch(); };
    }

    public RegistryClient client(RegistryClient.Mode mode) { return new RegistryClient(trustRoot(), source(), mode); }

    /** The transport key pair of a node, so a test can sign a peer message as that node. */
    public KeyPair transportKeys(String nodeId) { return nodes.get(nodeId).transport; }
    public ArtefactKeyStore artefactKeys(String nodeId) { return nodes.get(nodeId).artefactKeys; }
    public ECPublicKey transportPublic(String nodeId) { return (ECPublicKey) nodes.get(nodeId).transport.getPublic(); }
}
