package org.tsicoop.dxnode.framework;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.artefact.ArtefactKeyStore;
import org.tsicoop.dxnode.artefact.Jws;

import static org.junit.jupiter.api.Assertions.*;

/** Spec group UT-RSP: L1 on sync replies (C7). */
class ResponseSchemaTest {

    private static final TransferEngine ENGINE = TransferEngine.getInstance();
    private static String jws;

    @BeforeAll static void keys() throws Exception {
        ArtefactKeyStore ks = new ArtefactKeyStore();
        ks.generate(Jws.EDDSA, "test-cm-b-1");
        jws = ks.sign("test-cm-b-1", "dpdp-relay+jwt", new ObjectMapper().readTree("{\"jti\":\"r1\",\"exp\":4102444800}"));
    }

    private static JSONObject json(String s) throws Exception { return (JSONObject) new JSONParser().parse(s); }

    private static JSONObject meta(String responseSchema, String rules) throws Exception {
        String m = "{\"format\":\"json\"" + (responseSchema == null ? "" : ",\"response_schema\":" + responseSchema)
                + (rules == null ? "" : ",\"governance_rules\":{\"pii_anonymization\":" + rules + "}") + "}";
        return json(m);
    }

    private static final String SCHEMA = "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"decision\"],"
            + "\"properties\":{\"decision\":{\"type\":\"string\",\"enum\":[\"ALLOW\",\"DENY\"]},"
            + "\"artefacts\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}}}";

    private static String failure(JSONObject reply, JSONObject meta, boolean relax) {
        return assertThrows(InvalidReplyException.class, () -> ENGINE.validateResponse(reply, meta, relax)).getMessage();
    }

    private static String failure(JSONObject reply, JSONObject meta, boolean relax, String correlation) {
        return assertThrows(InvalidReplyException.class, () -> ENGINE.validateResponse(reply, meta, relax, correlation)).getMessage();
    }

    /** UT-RSP-01: a reply that matches passes, and is not changed. */
    @Test
    void reply_matchingTheSchema_passesUnchanged() throws Exception {
        JSONObject reply = json("{\"decision\":\"ALLOW\"}");
        String before = reply.toJSONString();
        ENGINE.validateResponse(reply, meta(SCHEMA, null), false);
        assertEquals(before, reply.toJSONString());
    }

    /** UT-RSP-02: a reply outside the schema is rejected with the mapped error. */
    @Test
    void reply_outsideTheSchema_isRejected_withTheMappedError() throws Exception {
        for (String bad : new String[]{"{}", "{\"decision\":\"MAYBE\"}", "{\"decision\":1}", "{\"decision\":\"ALLOW\",\"phone\":\"9999999999\"}"}) {
            String msg = failure(json(bad), meta(SCHEMA, null), false);
            assertTrue(msg.startsWith("ERR_INVALID_RESPONSE: "), msg);
        }
        assertEquals("ERR_INVALID_REQUEST", org.tsicoop.dxnode.protocol.ErrorCodes.standardFor("ERR_INVALID_RESPONSE"), "maps onto the standard code");
    }

    /** UT-RSP-03: a signed artefact in a valid reply passes unchanged and still verifies. */
    @Test
    void reply_carryingASignedArtefact_passesUnchanged() throws Exception {
        JSONObject reply = new JSONObject();
        reply.put("decision", "ALLOW");
        org.json.simple.JSONArray a = new org.json.simple.JSONArray();
        a.add(jws);
        reply.put("artefacts", a);
        String before = reply.toJSONString();
        ENGINE.validateResponse(reply, meta(SCHEMA, null), false);
        assertEquals(before, reply.toJSONString());
        assertEquals(jws, ((org.json.simple.JSONArray) reply.get("artefacts")).get(0));
    }

    @Test
    void contractWithNoResponseSchema_isNotChecked() throws Exception {
        ENGINE.validateResponse(json("{\"anything\":[1,2,3]}"), meta(null, null), false);
        ENGINE.validateResponse(json("{\"anything\":1}"), null, false);
    }

    /** The caller sees a reply the receiver has already anonymised: a masked number is a string, so that field's rules are lifted. */
    @Test
    void anonymisedField_isRelaxedOnTheCaller_notOnTheReceiver() throws Exception {
        String schema = "{\"type\":\"object\",\"required\":[\"mobile\"],\"properties\":{\"mobile\":{\"type\":\"integer\"}}}";
        JSONObject rules = null;
        JSONObject m = meta(schema, "{\"mobile\":\"MASK\"}");
        ENGINE.validateResponse(json("{\"mobile\":\"****3210\"}"), m, true);                       // caller: masked, accepted
        assertTrue(failure(json("{\"mobile\":\"****3210\"}"), m, false).startsWith("ERR_INVALID_RESPONSE"));   // receiver checks the raw reply
        ENGINE.validateResponse(json("{\"mobile\":9876543210}"), m, false);                         // the responder's raw integer is fine
        assertTrue(failure(json("{}"), m, true).startsWith("ERR_INVALID_RESPONSE"), "a missing field is still caught on the caller");
    }

    /** A schema that cannot be applied fails closed: no reply is accepted against a contract the node cannot check. */
    @Test
    void schemaThatCannotBeApplied_failsClosed() throws Exception {
        String msg = failure(json("{\"a\":1}"), meta("{\"type\":\"no-such-type\"}", null), false);
        assertTrue(msg.startsWith("ERR_INVALID_RESPONSE"), msg);
    }

    // ------------------------------------------------------------------ replies on profile contracts are enveloped (author, 27 Nov 2026)

    private static final String CORR = "0a7d3d2e-2c0b-4f4a-8a53-0f7f4b5d9e11";

    private static JSONObject systemMeta() throws Exception {
        // the response schema describes the whole envelope and constrains its body (service-specific part)
        String schema = "{\"type\":\"object\",\"required\":[\"body\"],\"properties\":{\"body\":{\"type\":\"object\",\"additionalProperties\":false,"
                + "\"required\":[\"decision\"],\"properties\":{\"decision\":{\"type\":\"string\",\"enum\":[\"ALLOW\",\"DENY\"]}}}}}";
        return json("{\"format\":\"json\",\"system\":true,\"response_schema\":" + schema + "}");
    }

    private static JSONObject envelopedReply(String body, String correlation) throws Exception {
        return json("{\"dpdp\":\"1.0\",\"service\":\"relay.consent.decision\",\"message_id\":\"6f1c2a1e-7b1b-4b53-9d58-2f1d4f6a9a10\","
                + "\"correlation_id\":\"" + correlation + "\",\"sent_at\":\"2026-11-27T10:00:00Z\",\"artefacts\":[\"" + jws + "\"],\"body\":" + body + "}");
    }

    @Test
    void profileReply_validEnvelopeAndBody_passesUnchanged_withItsSignedArtefact() throws Exception {
        JSONObject reply = envelopedReply("{\"decision\":\"ALLOW\"}", CORR);
        String before = reply.toJSONString();
        ENGINE.validateResponse(reply, systemMeta(), true, CORR);
        ENGINE.validateResponse(reply, systemMeta(), false, CORR);
        assertEquals(before, reply.toJSONString());
        assertEquals(jws, ((org.json.simple.JSONArray) reply.get("artefacts")).get(0));
    }

    /** Step 1: the envelope. A bare body, as a non-enveloped responder would return, is refused. */
    @Test
    void profileReply_thatIsNotAnEnvelope_isRejected() throws Exception {
        String msg = failure(json("{\"body\":{\"decision\":\"ALLOW\"}}"), systemMeta(), false);
        assertTrue(msg.startsWith("ERR_INVALID_RESPONSE: the reply is not a valid envelope"), msg);
        assertTrue(failure(json("{\"decision\":\"ALLOW\"}"), systemMeta(), false).contains("not a valid envelope"));
        JSONObject noArtefacts = envelopedReply("{\"decision\":\"ALLOW\"}", CORR);
        noArtefacts.remove("artefacts");
        assertTrue(failure(noArtefacts, systemMeta(), false).contains("not a valid envelope"));
    }

    /** Step 2: the body against the service schema, even when the envelope is fine. */
    @Test
    void profileReply_withAnEnvelopeButABodyOutsideTheServiceSchema_isRejected() throws Exception {
        for (String body : new String[]{"{}", "{\"decision\":\"MAYBE\"}", "{\"decision\":\"ALLOW\",\"phone\":\"9999999999\"}"}) {
            String msg = failure(envelopedReply(body, CORR), systemMeta(), false, CORR);
            assertTrue(msg.startsWith("ERR_INVALID_RESPONSE: the reply does not match"), msg);
        }
    }

    /** The reply is tied to its request by correlation_id. */
    @Test
    void profileReply_answeringADifferentRequest_isRejected() throws Exception {
        String msg = failure(envelopedReply("{\"decision\":\"ALLOW\"}", "11111111-2222-4333-8444-555555555555"), systemMeta(), false, CORR);
        assertTrue(msg.contains("correlation_id"), msg);
        ENGINE.validateResponse(envelopedReply("{\"decision\":\"ALLOW\"}", "11111111-2222-4333-8444-555555555555"), systemMeta(), false, null);   // no request id to compare: not checked
    }

    /** Exception (the author's call): a data contract's reply is not enveloped, so a bare reply still passes there. */
    @Test
    void dataContractReply_isNotEnveloped() throws Exception {
        ENGINE.validateResponse(json("{\"decision\":\"ALLOW\"}"), meta(SCHEMA, null), false, CORR);
    }
}
