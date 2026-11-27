package org.tsicoop.dxnode.artefact;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

/** Spec group UT-ART: JWS sign and verify, algorithm policy, sign by key reference. */
class JwsTest {

    private static final ObjectMapper M = new ObjectMapper();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private static JsonNode json(String s) throws Exception { return M.readTree(s); }

    private static String codeOf(ArtefactException e) { return e.code(); }

    /** UT-ART-02 */
    @Test
    void jws_eddsa_roundTrips_andTamperedPayloadFails() throws Exception {
        ArtefactKeyStore ks = new ArtefactKeyStore();
        ks.generate(Jws.EDDSA, "cm-a-2026-1");
        String jws = ks.sign("cm-a-2026-1", "dpdp-pca+jwt", json("{\"jti\":\"1\",\"purpose\":\"KYC\"}"));
        Jws.Verified v = Jws.verify(jws, ks);
        assertEquals("cm-a-2026-1", v.kid());
        assertEquals("dpdp-pca+jwt", v.typ());
        assertEquals("KYC", v.payload.get("purpose").asText());

        String[] p = jws.split("\\.");
        String tampered = p[0] + "." + B64.encodeToString("{\"jti\":\"1\",\"purpose\":\"ADS\"}".getBytes(StandardCharsets.UTF_8)) + "." + p[2];
        ArtefactException e = assertThrows(ArtefactException.class, () -> Jws.verify(tampered, ks));
        assertEquals("ERR_INVALID_JWS_SIGNATURE", codeOf(e));
    }

    /** UT-ART-03 */
    @Test
    void jws_es256_roundTrips_withRawSignature_andTamperedPayloadFails() throws Exception {
        ArtefactKeyStore ks = new ArtefactKeyStore();
        ks.generate(Jws.ES256, "df-1-2026-1");
        String jws = ks.sign("df-1-2026-1", "dpdp-event+jwt", json("{\"seq\":1}"));
        assertEquals(64, Base64.getUrlDecoder().decode(jws.split("\\.")[2]).length, "ES256 must be raw r||s, 64 bytes");
        assertEquals(1, Jws.verify(jws, ks).payload.get("seq").asInt());

        String[] p = jws.split("\\.");
        String tampered = p[0] + "." + B64.encodeToString("{\"seq\":2}".getBytes(StandardCharsets.UTF_8)) + "." + p[2];
        assertThrows(ArtefactException.class, () -> Jws.verify(tampered, ks));
    }

    private static String forged(String headerJson) {
        return B64.encodeToString(headerJson.getBytes(StandardCharsets.UTF_8)) + "."
             + B64.encodeToString("{\"jti\":\"1\"}".getBytes(StandardCharsets.UTF_8)) + "."
             + B64.encodeToString(new byte[64]);
    }

    /** UT-ART-04 */
    @Test
    void jws_rs256_andNone_andOtherAlgorithms_areRefused() throws Exception {
        ArtefactKeyStore ks = new ArtefactKeyStore();
        ks.generate(Jws.EDDSA, "k");
        for (String alg : new String[]{"RS256", "none", "NONE", "HS256", "ES384", "PS256", "es256"}) {
            ArtefactException e = assertThrows(ArtefactException.class,
                    () -> Jws.verify(forged("{\"alg\":\"" + alg + "\",\"kid\":\"k\"}"), ks), alg);
            assertEquals("ERR_INVALID_JWS_SIGNATURE", codeOf(e), alg);
        }
        assertThrows(ArtefactException.class, () -> Jws.verify(forged("{\"kid\":\"k\"}"), ks), "missing alg");
        assertThrows(ArtefactException.class, () -> Jws.sign("RS256", "k", null, new byte[0], null));
    }

    @Test
    void jws_algorithmMustMatchKeyType() throws Exception {
        ArtefactKeyStore ks = new ArtefactKeyStore();
        ks.generate(Jws.EDDSA, "ed");
        // Header claims ES256 but the key named is Ed25519.
        assertThrows(ArtefactException.class, () -> Jws.verify(forged("{\"alg\":\"ES256\",\"kid\":\"ed\"}"), ks));
    }

    @Test
    void jws_unknownKid_andKeySourceHeaders_areRefused() throws Exception {
        ArtefactKeyStore ks = new ArtefactKeyStore();
        ks.generate(Jws.EDDSA, "k");
        String good = ks.sign("k", null, json("{\"jti\":\"1\"}"));
        assertThrows(ArtefactException.class, () -> Jws.verify(good, new ArtefactKeyStore()), "unknown kid");
        assertThrows(ArtefactException.class, () -> Jws.verify(forged("{\"alg\":\"EdDSA\",\"kid\":\"k\",\"jwk\":{}}"), ks), "embedded jwk");
        assertThrows(ArtefactException.class, () -> Jws.verify(forged("{\"alg\":\"EdDSA\",\"kid\":\"k\",\"jku\":\"http://x\"}"), ks), "jku");
        assertThrows(ArtefactException.class, () -> Jws.verify("not.a", ks));
    }

    /** UT-ART-05: signing takes a key id; there is no way to get the private key out. */
    @Test
    void keyStore_signsByKeyId_andNeverExposesPrivateKey() throws Exception {
        for (Method m : ArtefactKeyStore.class.getMethods()) {
            assertFalse(PrivateKey.class.isAssignableFrom(m.getReturnType()), m.getName() + " returns a private key");
            assertFalse(m.getReturnType().getSimpleName().startsWith("KeyPair"), m.getName() + " returns a key pair");
        }
        ArtefactKeyStore ks = new ArtefactKeyStore();
        ks.generate(Jws.ES256, "k");
        String jwks = ks.publishedJwks().toString();
        assertFalse(jwks.contains("\"d\""), "JWKS must hold public parameters only");
        assertThrows(ArtefactException.class, () -> ks.sign("missing", null, json("{}")));
    }

    /** UT-ART-08 (first part): a retired key stops signing but still verifies and stays published. */
    @Test
    void keyStore_retiredKey_cannotSign_butStillVerifiesAndIsPublished() throws Exception {
        ArtefactKeyStore ks = new ArtefactKeyStore();
        ks.generate(Jws.EDDSA, "old");
        String earlier = ks.sign("old", null, json("{\"jti\":\"1\"}"));
        ks.generate(Jws.EDDSA, "new");
        ks.retire("old");
        assertThrows(ArtefactException.class, () -> ks.sign("old", null, json("{}")));
        assertNotNull(Jws.verify(earlier, ks), "earlier artefact still verifies");
        assertEquals(2, ks.publishedJwks().get("keys").size());
        assertTrue(ks.publishedJwks().get("keys").get(0).path("retired").asBoolean());
    }

    @Test
    void jwk_roundTrips_forBothKeyTypes() throws Exception {
        ArtefactKeyStore ks = new ArtefactKeyStore();
        ks.generate(Jws.EDDSA, "ed");
        ks.generate(Jws.ES256, "ec");
        for (String kid : new String[]{"ed", "ec"}) {
            JsonNode jwk = Jwk.toJwk(ks.resolve(kid), kid);
            assertEquals(ks.resolve(kid), Jwk.fromJwk(jwk), kid);
        }
        assertEquals("OKP", Jwk.toJwk(ks.resolve("ed"), "ed").get("kty").asText());
        assertEquals("P-256", Jwk.toJwk(ks.resolve("ec"), "ec").get("crv").asText());
        assertThrows(ArtefactException.class, () -> Jwk.fromJwk(json("{\"kty\":\"RSA\",\"n\":\"AQAB\",\"e\":\"AQAB\"}")));
    }

    @Test
    void signJson_signsCanonicalBytes_soLayoutDoesNotMatter() throws Exception {
        ArtefactKeyStore ks = new ArtefactKeyStore();
        ks.generate(Jws.EDDSA, "k");
        String a = ks.sign("k", null, json("{\"b\":1,\"a\":2}"));
        String b = ks.sign("k", null, json("{ \"a\":2, \"b\":1.0 }"));
        assertEquals(a.split("\\.")[1], b.split("\\.")[1], "same JCS payload");
    }
}
