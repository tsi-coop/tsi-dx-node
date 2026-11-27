package org.tsicoop.dxnode.artefact;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.util.Base64;

/**
 * Compact JWS (RFC 7515) with a closed algorithm set: EdDSA (Ed25519) and ES256 (P-256).
 * RS256, HS256, "none" and every other value are refused. The algorithm must match the key type,
 * so a header cannot steer a verifier onto a different algorithm.
 */
public final class Jws {

    public static final String EDDSA = "EdDSA";
    public static final String ES256 = "ES256";

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    /** A verified artefact: protected header, payload and the compact string it came from. */
    public static final class Verified {
        public final JsonNode header;
        public final JsonNode payload;
        public final String compact;
        Verified(JsonNode h, JsonNode p, String c) { header = h; payload = p; compact = c; }
        public String kid() { return header.get("kid").asText(); }
        public String typ() { return header.hasNonNull("typ") ? header.get("typ").asText() : null; }
    }

    private Jws() {}

    // ------------------------------------------------------------------ sign

    public static String sign(String alg, String kid, String typ, byte[] payload, PrivateKey key) throws ArtefactException {
        requireAllowed(alg);
        if (kid == null || kid.isEmpty()) throw new ArtefactException(ArtefactException.INVALID_REQUEST, "kid is required.");
        if (!keyMatches(alg, key)) throw new ArtefactException(ArtefactException.INVALID_JWS_SIGNATURE, "Key type does not match " + alg + ".");
        try {
            String header = "{\"alg\":\"" + alg + "\",\"kid\":" + MAPPER.writeValueAsString(kid)
                    + (typ != null ? ",\"typ\":" + MAPPER.writeValueAsString(typ) : "") + "}";
            String signingInput = B64.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "." + B64.encodeToString(payload);
            Signature s = signature(alg);
            s.initSign(key);
            s.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return signingInput + "." + B64.encodeToString(s.sign());
        } catch (ArtefactException e) {
            throw e;
        } catch (Exception e) {
            throw new ArtefactException(ArtefactException.INVALID_JWS_SIGNATURE, "Could not sign: " + e.getMessage());
        }
    }

    /** Signs the JCS form of a JSON payload, so the signed bytes do not depend on how it was serialised. */
    public static String signJson(String alg, String kid, String typ, JsonNode payload, PrivateKey key) throws ArtefactException {
        return sign(alg, kid, typ, Jcs.canonicalBytes(payload), key);
    }

    // ---------------------------------------------------------------- verify

    public static Verified verify(String compact, KeyResolver keys) throws ArtefactException {
        if (compact == null) throw bad("No JWS.");
        String[] parts = compact.split("\\.", -1);
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty()) throw bad("Not a compact JWS.");
        JsonNode header, payload;
        byte[] sig;
        try {
            header = MAPPER.readTree(B64D.decode(parts[0]));
            payload = MAPPER.readTree(B64D.decode(parts[1]));
            sig = B64D.decode(parts[2]);
        } catch (Exception e) {
            throw bad("Malformed JWS.");
        }
        if (header == null || !header.isObject()) throw bad("Malformed JWS header.");
        String alg = header.hasNonNull("alg") ? header.get("alg").asText() : null;
        requireAllowed(alg);
        if (header.has("crit") || header.has("jku") || header.has("jwk") || header.has("x5u")) {
            throw bad("Header names a key source or critical extension the node does not accept.");
        }
        if (!header.hasNonNull("kid")) throw bad("kid is required.");
        PublicKey key = keys.resolve(header.get("kid").asText());
        if (key == null) throw bad("Unknown key id.");
        if (!keyMatches(alg, key)) throw bad("Key type does not match " + alg + ".");
        try {
            Signature s = signature(alg);
            s.initVerify(key);
            s.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
            if (!s.verify(sig)) throw bad("Signature does not verify.");
        } catch (ArtefactException e) {
            throw e;
        } catch (Exception e) {
            throw bad("Signature could not be verified.");
        }
        return new Verified(header, payload, compact);
    }

    // ---------------------------------------------------------------- helpers

    private static void requireAllowed(String alg) throws ArtefactException {
        if (!EDDSA.equals(alg) && !ES256.equals(alg)) {
            throw bad("Algorithm " + alg + " is not allowed (EdDSA and ES256 only).");
        }
    }

    private static boolean keyMatches(String alg, java.security.Key key) {
        if (EDDSA.equals(alg)) return "EdDSA".equals(key.getAlgorithm()) || "Ed25519".equals(key.getAlgorithm());
        if (key instanceof ECPublicKey) return ((ECPublicKey) key).getParams().getCurve().getField().getFieldSize() == 256;
        if (key instanceof ECPrivateKey) return ((ECPrivateKey) key).getParams().getCurve().getField().getFieldSize() == 256;
        return false;
    }

    private static Signature signature(String alg) throws Exception {
        // ES256 signatures are the raw r||s form that JWS requires, not DER.
        return EDDSA.equals(alg) ? Signature.getInstance("Ed25519") : Signature.getInstance("SHA256withECDSAinP1363Format");
    }

    private static ArtefactException bad(String m) {
        return new ArtefactException(ArtefactException.INVALID_JWS_SIGNATURE, m);
    }
}
