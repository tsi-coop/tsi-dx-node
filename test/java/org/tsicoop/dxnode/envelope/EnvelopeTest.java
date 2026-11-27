package org.tsicoop.dxnode.envelope;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.artefact.ArtefactKeyStore;
import org.tsicoop.dxnode.artefact.Jws;
import org.tsicoop.dxnode.framework.TransferEngine;
import org.tsicoop.dxnode.testsupport.TestDb;

import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;

/** Spec group UT-PRT: envelope shape, data leg, DPDP-ARTEFACTS passing a JWS unchanged, CEF gone. */
class EnvelopeTest {

    private static final ObjectMapper M = new ObjectMapper();
    private static final Set<String> PACKS = Set.of("lifecycle/1");
    private static String jws;
    private static final ArtefactKeyStore KS = new ArtefactKeyStore();

    @BeforeAll static void keys() throws Exception {
        KS.generate(Jws.EDDSA, "test-cm-a-1");
        jws = KS.sign("test-cm-a-1", "dpdp-pca+jwt", M.readTree("{\"jti\":\"j1\",\"exp\":4102444800}"));
    }

    private static ObjectNode envelope() throws Exception {
        return (ObjectNode) M.readTree("{\"dpdp\":\"1.0\",\"service\":\"relay.consent.decision\",\"message_id\":\"6f1c2a1e-7b1b-4b53-9d58-2f1d4f6a9a10\","
                + "\"correlation_id\":\"0a7d3d2e-2c0b-4f4a-8a53-0f7f4b5d9e11\",\"sent_at\":\"2026-11-27T10:00:00Z\",\"artefacts\":[\"" + jws + "\"],\"body\":{}}");
    }

    private static void refused(Consumer<ObjectNode> mutate, String code) throws Exception {
        ObjectNode e = envelope();
        mutate.accept(e);
        EnvelopeException ex = assertThrows(EnvelopeException.class, () -> Envelope.validate(e, PACKS), e.toString());
        assertEquals(code, ex.code(), ex.getMessage());
    }

    // ------------------------------------------------------------------ UT-PRT-04: envelope shape

    @Test
    void envelope_validMessage_isAccepted() throws Exception {
        Envelope.validate(envelope(), PACKS);
    }

    @Test
    void envelope_missingOrWrongFields_areRefused() throws Exception {
        for (String f : new String[]{"dpdp", "service", "message_id", "correlation_id", "sent_at", "artefacts", "body"}) {
            refused(e -> e.remove(f), "ERR_INVALID_REQUEST");
        }
        refused(e -> e.put("dpdp", "2.0"), "ERR_INVALID_REQUEST");
        refused(e -> e.put("message_id", "not-a-uuid"), "ERR_INVALID_REQUEST");
        refused(e -> e.put("sent_at", "yesterday"), "ERR_INVALID_REQUEST");
        refused(e -> e.putArray("artefacts").add("not a jws"), "ERR_INVALID_REQUEST");
        refused(e -> e.put("body", "text"), "ERR_INVALID_REQUEST");
    }

    @Test
    void envelope_unknownFieldWithoutAPack_isRefused() throws Exception {
        refused(e -> e.put("extra", 1), "ERR_INVALID_REQUEST");
    }

    /** The author's answer to D4: an optional pack; unsupported gives ERR_EXTENSION_UNSUPPORTED. */
    @Test
    void envelope_pack_supportedAllowsExtensionFields_unsupportedIsAnswered_ERR_EXTENSION_UNSUPPORTED() throws Exception {
        ObjectNode ok = envelope();
        ok.put("pack", "lifecycle/1").put("extra", 1);
        Envelope.validate(ok, PACKS);
        refused(e -> e.put("pack", "lifecycle/2"), "ERR_EXTENSION_UNSUPPORTED");
        refused(e -> e.put("pack", "Bad Pack"), "ERR_INVALID_REQUEST");
        // with none supported (the node today), any declared pack is refused
        ObjectNode declared = envelope();
        declared.put("pack", "lifecycle/1");
        assertEquals("ERR_EXTENSION_UNSUPPORTED", assertThrows(EnvelopeException.class, () -> Envelope.validate(declared, Set.of())).code());
    }

    // ------------------------------------------------------------------ UT-PRT-03: data leg

    private static ObjectNode dataLeg() throws Exception {
        return (ObjectNode) M.readTree("{\"dpdp_ref\":{\"basis\":{\"type\":\"CONSENT\",\"artefact_id\":\"pca_123\"},"
                + "\"subject_ref\":{\"scheme\":\"CM_TOKEN\",\"id\":\"sub_9f8e7d6c5b4a\"},\"purpose_code\":\"KYC\"},\"payload\":{\"amount\":100}}");
    }

    @Test
    void dataLeg_opaqueSubject_isAccepted() throws Exception {
        DataLeg.validate(dataLeg());
    }

    private static ObjectNode withSubject(String scheme, String id) throws Exception {
        ObjectNode m = dataLeg();
        ((ObjectNode) m.get("dpdp_ref").get("subject_ref")).put("scheme", scheme).put("id", id);
        return m;
    }

    /** Both schemes the spec names are accepted, with a valid token. */
    @Test
    void dataLeg_validCmToken_andValidFidId_areAccepted() throws Exception {
        DataLeg.validate(withSubject("CM_TOKEN", "sub_0123456789ab"));
        DataLeg.validate(withSubject("FID_ID", "sub_0123456789abcdef0123456789abcdef"));
        DataLeg.validate(withSubject("CM_TOKEN", "sub_" + "a".repeat(64)));          // longest allowed
    }

    /** UT-PRT-03 (DL-003): a handle as subject_ref.id is refused, whatever scheme is claimed. */
    @Test
    void dataLeg_aHandleAsSubject_isRefused_ERR_INVALID_REQUEST() throws Exception {
        for (String handle : new String[]{"ravi@nidhicm.example.in", "ravi.k-2@kavericm.example.in", "a@b.example", "9999999999", "ravi"}) {
            for (String scheme : new String[]{"CM_TOKEN", "FID_ID"}) {
                EnvelopeException e = assertThrows(EnvelopeException.class, () -> DataLeg.validate(withSubject(scheme, handle)), handle);
                assertEquals("ERR_INVALID_REQUEST", e.code(), "not ERR_INVALID_HANDLE_FORMAT, which is for resolution only");
            }
        }
    }

    /** A malformed token is refused: wrong prefix, case, characters, or length. */
    @Test
    void dataLeg_aMalformedToken_isRefused() throws Exception {
        for (String bad : new String[]{"sub_", "sub_abc", "sub_0123456789a", "sub_" + "a".repeat(65), "SUB_0123456789ab",
                "sub_0123456789AB", "sub_0123456789xy", "tok_0123456789ab", "sub-0123456789ab", " sub_0123456789ab", "sub_0123456789ab "}) {
            EnvelopeException e = assertThrows(EnvelopeException.class, () -> DataLeg.validate(withSubject("CM_TOKEN", bad)), "[" + bad + "]");
            assertEquals("ERR_INVALID_REQUEST", e.code());
        }
        assertThrows(EnvelopeException.class, () -> DataLeg.validate(withSubject("HANDLE", "sub_0123456789ab")), "unknown scheme");
        assertThrows(EnvelopeException.class, () -> DataLeg.validate(withSubject("cm_token", "sub_0123456789ab")), "scheme is case-sensitive");
        ObjectNode noId = dataLeg();
        ((ObjectNode) noId.get("dpdp_ref").get("subject_ref")).remove("id");
        assertThrows(EnvelopeException.class, () -> DataLeg.validate(noId));
    }

    @Test
    void dataLeg_missingBasisOrPurposeOrPayload_isRefused() throws Exception {
        ObjectNode noBasis = dataLeg();
        ((ObjectNode) noBasis.get("dpdp_ref")).remove("basis");
        assertEquals("ERR_BASIS_MISSING", assertThrows(EnvelopeException.class, () -> DataLeg.validate(noBasis)).code());
        ObjectNode noRef = dataLeg();
        noRef.remove("dpdp_ref");
        assertEquals("ERR_BASIS_MISSING", assertThrows(EnvelopeException.class, () -> DataLeg.validate(noRef)).code());
        ObjectNode noPurpose = dataLeg();
        ((ObjectNode) noPurpose.get("dpdp_ref")).remove("purpose_code");
        assertThrows(EnvelopeException.class, () -> DataLeg.validate(noPurpose));
        ObjectNode noPayload = dataLeg();
        noPayload.remove("payload");
        assertThrows(EnvelopeException.class, () -> DataLeg.validate(noPayload));
        ObjectNode extra = dataLeg();
        extra.put("principal_id", "cust-1");
        assertThrows(EnvelopeException.class, () -> DataLeg.validate(extra), "no stray identifier beside dpdp_ref and payload");
    }

    // ------------------------------------------------------------------ UT-PRT-01 and 02: wired into both lanes

    private static JSONObject systemMeta() throws Exception { return (JSONObject) new JSONParser().parse("{\"format\":\"json\",\"system\":true}"); }
    private static JSONObject dataMeta() throws Exception { return (JSONObject) new JSONParser().parse("{\"format\":\"json\"}"); }
    private static JSONObject artefactsSchema() throws Exception { return (JSONObject) new JSONParser().parse(Envelope.artefactsContractSchema()); }

    /** UT-PRT-02: a compact JWS in artefacts[] reaches the receiver unchanged through governance on both ends. */
    @Test
    void dpdpArtefacts_carriesTheJwsUnchanged_throughGovernance() throws Exception {
        byte[] sent = envelope().toString().getBytes(StandardCharsets.UTF_8);
        TransferEngine engine = TransferEngine.getInstance();
        byte[] governed = engine.applyGovernance(sent, "json", artefactsSchema(), systemMeta());             // sender side
        engine.validateInbound(governed, "json", artefactsSchema(), systemMeta());                          // receiver side
        JSONObject received = (JSONObject) new JSONParser().parse(new String(governed, StandardCharsets.UTF_8));
        assertEquals(jws, ((org.json.simple.JSONArray) received.get("artefacts")).get(0), "the JWS string is identical");
        // and it still verifies at the receiver, against the issuer's key
        Jws.Verified v = Jws.verify((String) ((org.json.simple.JSONArray) received.get("artefacts")).get(0), KS);
        assertEquals("dpdp-pca+jwt", v.typ());
    }

    @Test
    void dpdpArtefacts_bodyMustBeEmpty_soACmCarriesNoData() throws Exception {
        ObjectNode e = envelope();
        ((ObjectNode) e.get("body")).put("phone", "9999999999");
        byte[] bytes = e.toString().getBytes(StandardCharsets.UTF_8);
        assertThrows(IllegalArgumentException.class, () -> TransferEngine.getInstance().validateInbound(bytes, "json", artefactsSchema(), systemMeta()));
    }

    @Test
    void governance_refusesAnEnvelopeThatIsNotOne_onBothSides() throws Exception {
        byte[] bad = "{\"hello\":\"world\"}".getBytes(StandardCharsets.UTF_8);
        TransferEngine engine = TransferEngine.getInstance();
        assertTrue(assertThrows(IllegalArgumentException.class, () -> engine.applyGovernance(bad, "json", artefactsSchema(), systemMeta())).getMessage().contains("ERR_INVALID_REQUEST"));
        assertThrows(IllegalArgumentException.class, () -> engine.validateInbound(bad, "json", artefactsSchema(), systemMeta()));
    }

    @Test
    void governance_dataContractsMustCarryTheDataLegShape_andNeverAHandle() throws Exception {
        TransferEngine engine = TransferEngine.getInstance();
        JSONObject open = (JSONObject) new JSONParser().parse("{\"type\":\"object\"}");
        byte[] good = dataLeg().toString().getBytes(StandardCharsets.UTF_8);
        engine.applyGovernance(good, "json", open, dataMeta());
        engine.validateInbound(good, "json", open, dataMeta());
        ObjectNode handle = withSubject("CM_TOKEN", "ravi@nidhicm.example.in");
        byte[] bad = handle.toString().getBytes(StandardCharsets.UTF_8);
        assertThrows(IllegalArgumentException.class, () -> engine.applyGovernance(bad, "json", open, dataMeta()), "refused before it is sent");
        assertThrows(IllegalArgumentException.class, () -> engine.validateInbound(bad, "json", open, dataMeta()), "and refused on receipt");
    }

    /** UT-PRT-01: CEF is gone. A CEF document is refused on either kind of contract. */
    @Test
    void cef_documentIsRefused_andNoCefContractExists() throws Exception {
        byte[] cef = ("{\"cef_version\":\"1.0\",\"events\":[{\"event_id\":\"e1\",\"event_type\":\"CONSENT_GRANTED\","
                + "\"event_time\":\"2026-11-27T10:00:00Z\",\"fiduciary_id\":\"f\",\"principal_id\":\"p\"}]}").getBytes(StandardCharsets.UTF_8);
        TransferEngine engine = TransferEngine.getInstance();
        JSONObject open = (JSONObject) new JSONParser().parse("{\"type\":\"object\"}");
        assertThrows(IllegalArgumentException.class, () -> engine.validateInbound(cef, "json", artefactsSchema(), systemMeta()));
        assertThrows(IllegalArgumentException.class, () -> engine.validateInbound(cef, "json", open, dataMeta()));
        assertThrows(ClassNotFoundException.class, () -> Class.forName("org.tsicoop.dxnode.framework.CefEvents"));
    }

    /** CSV data contracts are outside the JSON data-leg format; the check leaves them alone (open question for the author). */
    @Test
    void protocolChecks_leaveCsvAlone() {
        ProtocolChecks.check("a,b\n1,2\n".getBytes(StandardCharsets.UTF_8), "csv", null);
    }

    // ------------------------------------------------------------------ L2 follows the business fields into payload

    private static JSONObject piiMeta() throws Exception {
        return (JSONObject) new JSONParser().parse("{\"format\":\"json\",\"governance_rules\":{\"pii_anonymization\":{\"mobile\":\"MASK\"}}}");
    }

    private static JSONObject piiSchema() throws Exception {
        return (JSONObject) new JSONParser().parse("{\"type\":\"object\",\"properties\":{\"dpdp_ref\":{\"type\":\"object\"},"
                + "\"payload\":{\"type\":\"object\",\"properties\":{\"mobile\":{\"type\":\"string\",\"pattern\":\"^[0-9]{10}$\"}}}}}");
    }

    private static ObjectNode withMobile(String mobile) throws Exception {
        ObjectNode m = dataLeg();
        ((ObjectNode) m.get("payload")).put("mobile", mobile);
        return m;
    }

    /** A data-leg message keeps its PII rules: they apply to the fields inside payload, and dpdp_ref is left alone. */
    @Test
    void governance_piiRules_applyInsidePayload_ofADataLegMessage() throws Exception {
        TransferEngine engine = TransferEngine.getInstance();
        byte[] governed = engine.applyGovernance(withMobile("9999912345").toString().getBytes(StandardCharsets.UTF_8), "json", piiSchema(), piiMeta());
        JSONObject out = (JSONObject) new JSONParser().parse(new String(governed, StandardCharsets.UTF_8));
        assertEquals("****2345", ((JSONObject) out.get("payload")).get("mobile"), "masked inside payload");
        assertEquals("sub_9f8e7d6c5b4a", ((JSONObject) ((JSONObject) out.get("dpdp_ref")).get("subject_ref")).get("id"), "dpdp_ref untouched");

        engine.validateInbound(governed, "json", piiSchema(), piiMeta());       // the receiver accepts what was masked
        byte[] raw = withMobile("9999912345").toString().getBytes(StandardCharsets.UTF_8);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> engine.validateInbound(raw, "json", piiSchema(), piiMeta()),
                "the receiver refuses a sender that did not anonymise the field");
        assertTrue(e.getMessage().contains("Contract Violation"), e.getMessage());
    }
}
