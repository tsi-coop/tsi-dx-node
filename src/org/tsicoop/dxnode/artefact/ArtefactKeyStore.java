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
 * This implementation holds keys in memory. A persistent, encrypted-at-rest store is C13.
 */
public final class ArtefactKeyStore implements KeyResolver {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final class Entry {
        final String alg; final KeyPair pair; boolean retired;
        Entry(String alg, KeyPair pair) { this.alg = alg; this.pair = pair; }
    }

    private final Map<String, Entry> keys = new LinkedHashMap<>();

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
        e.retired = true;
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
