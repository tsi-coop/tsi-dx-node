package org.tsicoop.dxnode.artefact;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The node's artefact signing keys. Callers sign by key id: the private key never leaves this class,
 * and there is no method that returns it. Public keys are published as a JWKS (registry entry
 * {@code artefact_jwks}). Retired keys stay published; only the registry decides when they may be dropped (SIG-005).
 *
 * Keys live in memory; with a {@link Persistence} (C11) they are also saved when made or retired, and loaded when the
 * store is built, so they survive a restart. Encryption at rest is C13.
 */
public final class ArtefactKeyStore implements KeyResolver {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** Where keys are kept between runs. */
    public interface Persistence {
        /** A stored key: algorithm, PKCS#8 private key (DER), public key as JWK, and whether it is retired. */
        final class Stored {
            public final String kid, alg; public final byte[] privatePkcs8; public final JsonNode publicJwk; public final boolean retired;
            public Stored(String kid, String alg, byte[] privatePkcs8, JsonNode publicJwk, boolean retired) {
                this.kid = kid; this.alg = alg; this.privatePkcs8 = privatePkcs8; this.publicJwk = publicJwk; this.retired = retired;
            }
        }
        java.util.List<Stored> loadAll() throws Exception;
        void save(String kid, String alg, byte[] privatePkcs8, ObjectNode publicJwk) throws Exception;
        void markRetired(String kid) throws Exception;
    }

    private static final class Entry {
        final String alg; final KeyPair pair; boolean retired;
        Entry(String alg, KeyPair pair) { this.alg = alg; this.pair = pair; }
    }

    private final Map<String, Entry> keys = new LinkedHashMap<>();
    private final Persistence persistence;

    /** A store that forgets its keys when the process ends (tests). */
    public ArtefactKeyStore() { this.persistence = null; }

    /** A store that loads what was saved and saves what it makes. */
    public ArtefactKeyStore(Persistence persistence) throws ArtefactException {
        this.persistence = persistence;
        try {
            for (Persistence.Stored k : persistence.loadAll()) {
                java.security.KeyFactory kf = java.security.KeyFactory.getInstance(Jws.EDDSA.equals(k.alg) ? "Ed25519" : "EC");
                java.security.PrivateKey priv = kf.generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(k.privatePkcs8));
                PublicKey pub = Jwk.fromJwk(k.publicJwk);
                Entry e = new Entry(k.alg, new KeyPair(pub, priv));
                e.retired = k.retired;
                keys.put(k.kid, e);
            }
        } catch (Exception e) {
            throw new ArtefactException(ArtefactException.INVALID_REQUEST, "Stored artefact keys could not be loaded: " + e.getMessage());
        }
    }

    /** Generates a key of the given algorithm (EdDSA or ES256) under the given key id. */
    public synchronized String generate(String alg, String kid) throws ArtefactException {
        if (keys.containsKey(kid)) throw new ArtefactException(ArtefactException.INVALID_REQUEST, "Key id already exists: " + kid);
        try {
            KeyPair kp;
            if (Jws.EDDSA.equals(alg)) {
                kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            } else if (Jws.ES256.equals(alg)) {
                KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
                g.initialize(new ECGenParameterSpec("secp256r1"));
                kp = g.generateKeyPair();
            } else {
                throw new ArtefactException(ArtefactException.INVALID_REQUEST, "Algorithm " + alg + " is not allowed.");
            }
            if (persistence != null) persistence.save(kid, alg, kp.getPrivate().getEncoded(), Jwk.toJwk(kp.getPublic(), kid));
            keys.put(kid, new Entry(alg, kp));
            return kid;
        } catch (ArtefactException e) {
            throw e;
        } catch (Exception e) {
            throw new ArtefactException(ArtefactException.INVALID_REQUEST, "Key generation failed: " + e.getMessage());
        }
    }

    /** Signs a JSON payload (JCS form) with the key named by {@code kid}. */
    public synchronized String sign(String kid, String typ, JsonNode payload) throws ArtefactException {
        Entry e = requireActive(kid);
        return Jws.signJson(e.alg, kid, typ, payload, e.pair.getPrivate());
    }

    public synchronized String sign(String kid, String typ, byte[] payload) throws ArtefactException {
        Entry e = requireActive(kid);
        return Jws.sign(e.alg, kid, typ, payload, e.pair.getPrivate());
    }

    /** A retired key no longer signs but is still published and still verifies earlier artefacts. */
    public synchronized void retire(String kid) throws ArtefactException {
        Entry e = keys.get(kid);
        if (e == null) throw new ArtefactException(ArtefactException.INVALID_REQUEST, "Unknown key id: " + kid);
        if (persistence != null) {
            try { persistence.markRetired(kid); }
            catch (Exception ex) { throw new ArtefactException(ArtefactException.INVALID_REQUEST, "Could not save the retirement of " + kid + ": " + ex.getMessage()); }
        }
        e.retired = true;
    }

    /** The key ids, with algorithm and whether each is retired, oldest first. */
    public synchronized java.util.List<String[]> list() {
        java.util.List<String[]> out = new java.util.ArrayList<>();
        for (Map.Entry<String, Entry> k : keys.entrySet())
            out.add(new String[]{k.getKey(), k.getValue().alg, k.getValue().retired ? "Retired" : "Active"});
        return out;
    }

    @Override
    public synchronized PublicKey resolve(String kid) {
        Entry e = keys.get(kid);
        return e == null ? null : e.pair.getPublic();
    }

    /** Public keys as a JWKS, retired keys included. */
    public synchronized ObjectNode publishedJwks() throws ArtefactException {
        ArrayNode arr = MAPPER.createArrayNode();
        for (Map.Entry<String, Entry> k : keys.entrySet()) {
            ObjectNode jwk = Jwk.toJwk(k.getValue().pair.getPublic(), k.getKey());
            if (k.getValue().retired) jwk.put("retired", true);
            arr.add(jwk);
        }
        ObjectNode out = MAPPER.createObjectNode();
        out.set("keys", arr);
        return out;
    }

    private Entry requireActive(String kid) throws ArtefactException {
        Entry e = keys.get(kid);
        if (e == null) throw new ArtefactException(ArtefactException.INVALID_REQUEST, "Unknown key id: " + kid);
        if (e.retired) throw new ArtefactException(ArtefactException.INVALID_REQUEST, "Key " + kid + " is retired and cannot sign.");
        return e;
    }
}
