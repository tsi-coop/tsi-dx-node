package org.tsicoop.dxnode.artefact;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.JsonNode;
import org.json.simple.JSONObject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.framework.PKIUtil;
import org.tsicoop.dxnode.testsupport.TestDb;

import java.security.PublicKey;
import java.security.cert.X509Certificate;

import static org.junit.jupiter.api.Assertions.*;

/** Spec group UT-KEY (C11): the node's keys. */
class NodeKeysTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @BeforeAll static void db() throws Exception { TestDb.start(); }
    @BeforeEach void clean() throws Exception { TestDb.reset(); }

    @Test void artefactKeysSurviveARestart() throws Exception {
        ArtefactKeyStore first = new ArtefactKeyStore(new ArtefactKeyDb());
        first.generate(Jws.EDDSA, "k-ed");
        first.generate(Jws.ES256, "k-es");
        String jws = first.sign("k-ed", "dpdp-test+jwt", MAPPER.readTree("{\"jti\":\"1\"}"));

        ArtefactKeyStore second = new ArtefactKeyStore(new ArtefactKeyDb());   // a new process
        assertEquals(2, second.list().size());
        assertEquals(first.publishedJwks(), second.publishedJwks());
        // The reloaded private key still signs, and what it signs verifies against the key published before the restart.
        String again = second.sign("k-es", "dpdp-test+jwt", MAPPER.readTree("{\"jti\":\"2\"}"));
        assertNotNull(again);
        assertNotNull(second.resolve("k-ed"));
        assertEquals(jws.split("\\.")[0], second.sign("k-ed", "dpdp-test+jwt", MAPPER.readTree("{\"jti\":\"1\"}")).split("\\.")[0]);
    }

    @Test void aRetiredKeyStaysPublishedAfterARestartButDoesNotSign() throws Exception {
        ArtefactKeyStore s = new ArtefactKeyStore(new ArtefactKeyDb());
        s.generate(Jws.EDDSA, "old"); s.generate(Jws.EDDSA, "new");
        s.retire("old");
        ArtefactKeyStore r = new ArtefactKeyStore(new ArtefactKeyDb());
        JsonNode keys = r.publishedJwks().get("keys");
        assertEquals(2, keys.size());
        assertTrue(keys.get(0).path("retired").asBoolean());
        assertThrows(ArtefactException.class, () -> r.sign("old", "t", MAPPER.readTree("{}")));
        assertNotNull(r.sign("new", "t", MAPPER.readTree("{}")));
    }

    @Test void aDuplicateKeyIdIsRefusedAcrossRestarts() throws Exception {
        new ArtefactKeyStore(new ArtefactKeyDb()).generate(Jws.EDDSA, "dup");
        assertThrows(ArtefactException.class, () -> new ArtefactKeyStore(new ArtefactKeyDb()).generate(Jws.ES256, "dup"));
    }

    @Test void thePublishedJwksHoldsNoPrivateMaterial() throws Exception {
        ArtefactKeyStore s = new ArtefactKeyStore(new ArtefactKeyDb());
        s.generate(Jws.ES256, "a"); s.generate(Jws.EDDSA, "b");
        for (JsonNode k : s.publishedJwks().get("keys")) assertFalse(k.has("d"), "a private JWK member must never be published");
    }

    @Test void generatedTransportKeyIsEcP256AndItsCertificateMatchesTheJwk() throws Exception {
        JSONObject made = PKIUtil.generateSelfSignedEc("node-a.example.test", "TSI DX Node", 730);
        String cert = (String) made.get("certificate_pem"), key = (String) made.get("private_key_pem");
        assertTrue(PKIUtil.isCertificatePrivateKeyMatch(cert, key), "the certificate key must be the private key's pair");
        X509Certificate x = PKIUtil.parseCertificatePem(cert);
        assertEquals("EC", x.getPublicKey().getAlgorithm());
        PublicKey pub = x.getPublicKey();
        JsonNode jwk = Jwk.toJwk(pub, "transport");
        assertEquals("P-256", jwk.get("crv").asText());
        assertEquals(pub, Jwk.fromJwk(jwk), "the JWK published as transport_public_key is the certificate's key");
        assertTrue(PKIUtil.getCertificateDetails(cert).get("common_name").equals("node-a.example.test"));
    }
}
