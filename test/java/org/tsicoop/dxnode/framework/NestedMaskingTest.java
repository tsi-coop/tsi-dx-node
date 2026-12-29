package org.tsicoop.dxnode.framework;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

/** Defect 7: a contract's anonymisation rules reach a field wherever it is, inside objects and lists too. */
class NestedMaskingTest {

    private static final TransferEngine ENGINE = TransferEngine.getInstance();

    private static final String SCHEMA = "{\"type\":\"object\",\"required\":[\"applicant\"],\"additionalProperties\":false,\"properties\":{"
            + "\"phone\":{\"type\":\"string\",\"pattern\":\"^[0-9]{10}$\"},"
            + "\"applicant\":{\"type\":\"object\",\"properties\":{\"phone\":{\"type\":\"string\",\"pattern\":\"^[0-9]{10}$\"},\"city\":{\"type\":\"string\"}}},"
            + "\"guarantors\":{\"type\":\"array\",\"items\":{\"$ref\":\"#/definitions/person\"}}},"
            + "\"definitions\":{\"person\":{\"type\":\"object\",\"properties\":{\"phone\":{\"type\":\"string\",\"maxLength\":10},\"income\":{\"type\":\"number\"}}}}}";

    private static final String RECORD = "{\"phone\":\"9876543210\",\"applicant\":{\"phone\":\"9123456780\",\"city\":\"Pune\"},"
            + "\"guarantors\":[{\"phone\":\"9000000001\",\"income\":50000},{\"phone\":\"9000000002\",\"income\":70000}]}";

    private static JSONObject json(String s) throws Exception { return (JSONObject) new JSONParser().parse(s); }

    /** A data message as it is really sent: the record under "payload", beside the protocol's reference. */
    private static final String REF = "\"dpdp_ref\":{\"basis\":{\"type\":\"CONSENT\",\"artefact_id\":\"pca_1\"},"
            + "\"subject_ref\":{\"scheme\":\"CM_TOKEN\",\"id\":\"sub_0123456789ab\"},\"purpose_code\":\"LOAN\"}";
    private static final String MESSAGE = "{" + REF + ",\"payload\":" + RECORD + "}";

    private static JSONObject messageSchema() throws Exception {
        JSONObject record = json(SCHEMA);
        Object definitions = record.remove("definitions");
        JSONObject schema = json("{\"type\":\"object\",\"properties\":{\"dpdp_ref\":{\"type\":\"object\"}}}");
        ((JSONObject) schema.get("properties")).put("payload", record);
        schema.put("definitions", definitions);
        return schema;
    }

    private static JSONObject record(byte[] message) throws Exception {
        return (JSONObject) json(new String(message, StandardCharsets.UTF_8)).get("payload");
    }

    private static JSONObject meta() throws Exception {
        return json("{\"governance_rules\":{\"pii_anonymization\":{\"phone\":\"MASK\",\"income\":\"HASH\"}}}");
    }

    private static byte[] bytes(String s) { return s.getBytes(StandardCharsets.UTF_8); }

    private static void assertAllAnonymised(JSONObject out) {
        String text = out.toJSONString();
        for (String raw : new String[]{"9876543210", "9123456780", "9000000001", "9000000002", "50000", "70000"}) assertFalse(text.contains(raw), raw + " in " + text);
        assertEquals("****3210", out.get("phone"));
        JSONObject applicant = (JSONObject) out.get("applicant");
        assertEquals("****6780", applicant.get("phone"));
        assertEquals("Pune", applicant.get("city"), "a field with no rule is untouched");
        assertEquals("****0002", ((JSONObject) ((JSONArray) out.get("guarantors")).get(1)).get("phone"));
    }

    @Test
    void sender_anonymisesNestedFields_andTheReceiverAcceptsThem() throws Exception {
        byte[] sent = ENGINE.applyGovernance(bytes(MESSAGE), "json", messageSchema(), meta());
        assertAllAnonymised(record(sent));
        assertTrue(new String(sent, StandardCharsets.UTF_8).contains("sub_0123456789ab"), "the wrapper is untouched");
        ENGINE.validateInbound(sent, "json", messageSchema(), meta());
        assertAllAnonymised(json(new String(ENGINE.applyPiiOnly(bytes(RECORD), meta()), StandardCharsets.UTF_8)));
    }

    @Test
    void receiver_refusesANestedFieldSentInTheClear() throws Exception {
        JSONObject sent = json(new String(ENGINE.applyGovernance(bytes(MESSAGE), "json", messageSchema(), meta()), StandardCharsets.UTF_8));
        JSONObject record = (JSONObject) sent.get("payload");
        ((JSONObject) ((JSONArray) record.get("guarantors")).get(1)).put("phone", "9000000002");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ENGINE.validateInbound(bytes(sent.toJSONString()), "json", messageSchema(), meta()));
        assertTrue(e.getMessage().contains("field 'guarantors[1].phone' must be anonymised (MASK)"), e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> ENGINE.requireAnonymisedFields(record, meta()));
    }

    @Test
    void reply_withNestedAnonymisedFields_stillMatchesItsSchema() throws Exception {
        JSONObject metadata = meta();
        metadata.put("response_schema", json(SCHEMA));
        JSONObject anonymised = json(new String(ENGINE.applyPiiOnly(bytes(RECORD), meta()), StandardCharsets.UTF_8));
        ENGINE.validateResponse(anonymised, metadata, true);
        assertThrows(InvalidReplyException.class, () -> ENGINE.validateResponse(anonymised, metadata, false));
    }
}
