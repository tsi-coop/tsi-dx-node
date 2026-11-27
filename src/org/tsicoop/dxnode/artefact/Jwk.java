package org.tsicoop.dxnode.artefact;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

/** Public keys as JWK: Ed25519 (kty OKP) and P-256 (kty EC). Nothing else is accepted. */
public final class Jwk {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final byte[] ED25519_X509_PREFIX = hex("302a300506032b6570032100");
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private Jwk() {}

    public static ObjectNode toJwk(PublicKey key, String kid) throws ArtefactException {
        ObjectNode n = MAPPER.createObjectNode();
        if (key instanceof ECPublicKey) {
            ECPublicKey ec = (ECPublicKey) key;
            if (ec.getParams().getCurve().getField().getFieldSize() != 256) {
                throw new ArtefactException(ArtefactException.INVALID_JWS_SIGNATURE, "Only P-256 EC keys are supported.");
            }
            n.put("kty", "EC").put("crv", "P-256").put("kid", kid)
             .put("x", B64.encodeToString(fixed32(ec.getW().getAffineX())))
             .put("y", B64.encodeToString(fixed32(ec.getW().getAffineY())));
        } else if ("EdDSA".equals(key.getAlgorithm()) || "Ed25519".equals(key.getAlgorithm())) {
            byte[] enc = key.getEncoded();
            if (enc.length != ED25519_X509_PREFIX.length + 32 || !Arrays.equals(Arrays.copyOf(enc, 12), ED25519_X509_PREFIX)) {
                throw new ArtefactException(ArtefactException.INVALID_JWS_SIGNATURE, "Only Ed25519 keys are supported.");
            }
            n.put("kty", "OKP").put("crv", "Ed25519").put("kid", kid)
             .put("x", B64.encodeToString(Arrays.copyOfRange(enc, 12, 44)));
        } else {
            throw new ArtefactException(ArtefactException.INVALID_JWS_SIGNATURE, "Unsupported key type " + key.getAlgorithm());
        }
        return n;
    }

    public static PublicKey fromJwk(JsonNode jwk) throws ArtefactException {
        try {
            String kty = text(jwk, "kty"), crv = text(jwk, "crv");
            byte[] x = Base64.getUrlDecoder().decode(text(jwk, "x"));
            if ("OKP".equals(kty) && "Ed25519".equals(crv)) {
                if (x.length != 32) throw new IllegalArgumentException("bad Ed25519 key length");
                byte[] der = new byte[44];
                System.arraycopy(ED25519_X509_PREFIX, 0, der, 0, 12);
                System.arraycopy(x, 0, der, 12, 32);
                return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(der));
            }
            if ("EC".equals(kty) && "P-256".equals(crv)) {
                byte[] y = Base64.getUrlDecoder().decode(text(jwk, "y"));
                AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
                ap.init(new ECGenParameterSpec("secp256r1"));
                ECParameterSpec spec = ap.getParameterSpec(ECParameterSpec.class);
                return KeyFactory.getInstance("EC").generatePublic(
                        new ECPublicKeySpec(new ECPoint(new BigInteger(1, x), new BigInteger(1, y)), spec));
            }
            throw new IllegalArgumentException("unsupported key type");
        } catch (Exception e) {
            throw new ArtefactException(ArtefactException.INVALID_JWS_SIGNATURE, "Unusable JWK: " + e.getMessage());
        }
    }

    private static String text(JsonNode n, String f) {
        if (n == null || !n.hasNonNull(f)) throw new IllegalArgumentException("missing " + f);
        return n.get(f).asText();
    }

    private static byte[] fixed32(BigInteger v) {
        byte[] b = v.toByteArray();
        byte[] out = new byte[32];
        if (b.length > 32) System.arraycopy(b, b.length - 32, out, 0, 32);
        else System.arraycopy(b, 0, out, 32 - b.length, b.length);
        return out;
    }

    private static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return out;
    }
}
