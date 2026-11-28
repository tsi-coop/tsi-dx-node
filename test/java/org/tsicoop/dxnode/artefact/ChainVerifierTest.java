package org.tsicoop.dxnode.artefact;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** UT-ART-10: event chain and receipt verification, on chains this test signs itself. */
class ChainVerifierTest {

    private static final ObjectMapper M = new ObjectMapper();
    private static final long T0 = 1_795_165_200L;

    private final ArtefactKeyStore keys = new ArtefactKeyStore();
    private final String kid;
    private final ObjectNode bundle = M.createObjectNode();
    private String pcaJws;

    ChainVerifierTest() throws Exception {
        kid = keys.generate(Jws.EDDSA, "cm-test-1");
        ObjectNode pca = M.createObjectNode();
        pca.put("artefact_id", "pca_1").put("iss", "https://cm.example.in").put("iat", T0).put("nbf", T0).put("exp", T0 + 86400 * 30).put("jti", "j1");
        pca.putObject("consent_manager").put("domain", "cm.example.in");
        pcaJws = keys.sign(kid, "dpdp-pca+jwt", pca);
        bundle.put("verify_at", "2026-11-21T10:00:00Z");
        bundle.set("jwks", keys.publishedJwks());
        bundle.put("pca_jws", pcaJws);
        bundle.putArray("events");
    }

    private String event(int seq, String prevJws, String type) throws Exception {
        ObjectNode e = M.createObjectNode();
        e.put("artefact_id", "pca_1").put("event_id", "evt_" + seq).put("iat", T0 + seq).put("iss", "https://cm.example.in")
         .put("pca_sha256", ChainVerifier.sha(pcaJws)).put("seq", seq).put("type", type);
        e.putObject("details");
        if (prevJws == null) e.putNull("prev_event_sha256"); else e.put("prev_event_sha256", ChainVerifier.sha(prevJws));
        return keys.sign(kid, "dpdp-event+jwt", e);
    }

    private String receipt(int seq, String prevJws, String status) throws Exception {
        ObjectNode r = M.createObjectNode();
        r.put("artefact_id", "pca_1").put("erasure_request_id", "ers_1").put("erasure_status", status).put("receipt_seq", seq).put("receipt_id", "r" + seq);
        if (prevJws == null) r.putNull("prev_receipt_sha256"); else r.put("prev_receipt_sha256", ChainVerifier.sha(prevJws));
        return keys.sign(kid, "dpdp-receipt+jwt", r);
    }

    private void events(String... jws) { ArrayNode a = bundle.putArray("events"); for (String j : jws) a.add(j); }
    private void receipts(String... jws) {
        bundle.putObject("erasure_request").put("erasure_request_id", "ers_1").put("artefact_id", "pca_1");
        ArrayNode a = bundle.putArray("receipts"); for (String j : jws) a.add(j);
    }
    private ChainVerifier.Result run() { return ChainVerifier.verify(bundle, null); }

    /** UT-ART-10: a valid chain, with its receipts, passes. */
    @Test
    void aValidEventChainAndReceiptChain_pass() throws Exception {
        String e1 = event(1, null, "GRANTED"), e2 = event(2, e1, "UPDATED"), e3 = event(3, e2, "WITHDRAWN");
        events(e1, e2, e3);
        String r1 = receipt(1, null, "INCOMPLETE_PROCESSOR_UNCONFIRMED"), r2 = receipt(2, r1, "COMPLETED_FULL");
        receipts(r1, r2);
        ChainVerifier.Result r = run();
        assertTrue(r.ok(), r.findings.toString());
        assertTrue(r.checkedIds().containsAll(java.util.List.of("EVT-001", "STA-001", "RCP-003")));
    }

    /** UT-ART-10: a broken link is ERR_EVENT_CHAIN_BROKEN: a wrong previous hash, a gap in the sequence, a reordered chain. */
    @Test
    void aBrokenEventLink_isRefused_ERR_EVENT_CHAIN_BROKEN() throws Exception {
        String e1 = event(1, null, "GRANTED");
        events(e1, event(2, "not-the-previous-event", "UPDATED"));
        assertEquals(ChainVerifier.CODE_CHAIN_BROKEN, run().firstFailureCode(), "previous hash does not match");

        events(e1, event(3, e1, "UPDATED"));
        assertEquals(ChainVerifier.CODE_CHAIN_BROKEN, run().firstFailureCode(), "sequence gap");

        String e2 = event(2, e1, "UPDATED");
        events(e2, e1);
        assertFalse(run().ok(), "events out of order");
    }

    /** UT-ART-10: nothing may follow a terminal event, and a chain starts with GRANTED or DENIED. */
    @Test
    void anEventAfterATerminalEvent_orAChainThatStartsOffPath_isRefused() throws Exception {
        String e1 = event(1, null, "GRANTED"), e2 = event(2, e1, "WITHDRAWN");
        events(e1, e2, event(3, e2, "UPDATED"));
        ChainVerifier.Result r = run();
        assertTrue(r.failedIds().contains("STA-001"));
        assertEquals(ChainVerifier.CODE_CHAIN_BROKEN, r.firstFailureCode());

        events(event(1, null, "UPDATED"));
        assertTrue(run().failedIds().contains("STA-001"));
    }

    /** UT-ART-10: a receipt after a final receipt (a closed chain) is refused, and so is a receipt whose link is wrong. */
    @Test
    void aReceiptInAClosedChain_isRefused() throws Exception {
        String e1 = event(1, null, "GRANTED"), e2 = event(2, e1, "WITHDRAWN");
        events(e1, e2);
        String r1 = receipt(1, null, "COMPLETED_FULL");
        receipts(r1, receipt(2, r1, "COMPLETED_FULL"));
        ChainVerifier.Result r = run();
        assertTrue(r.failedIds().contains("RCP-003"), "a receipt after a final one");
        assertEquals(ChainVerifier.CODE_CHAIN_BROKEN, r.firstFailureCode());

        String open = receipt(1, null, "INCOMPLETE_PROCESSOR_UNCONFIRMED");
        receipts(open, receipt(2, "wrong", "COMPLETED_FULL"));
        assertTrue(run().failedIds().contains("RCP-003"), "wrong previous-receipt hash");
        receipts(open, receipt(3, open, "COMPLETED_FULL"));
        assertTrue(run().failedIds().contains("RCP-003"), "gap in receipt sequence");
    }

    /** The chain is only as good as the signatures: a tampered event, an unknown key and a disallowed algorithm are all refused. */
    @Test
    void signaturesAreChecked_tamperedUnknownKeyAndAlgorithm() throws Exception {
        String e1 = event(1, null, "GRANTED");
        String[] p = e1.split("\\.");
        JsonNode payload = M.readTree(java.util.Base64.getUrlDecoder().decode(p[1]));
        ((ObjectNode) payload).put("type", "DENIED");
        String forged = p[0] + "." + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(Jcs.canonicalBytes(payload)) + "." + p[2];
        events(forged);
        assertTrue(run().failedIds().contains("SIG-002"));

        ArtefactKeyStore other = new ArtefactKeyStore();
        String k2 = other.generate(Jws.ES256, "cm-test-2");
        ObjectNode ev = (ObjectNode) M.readTree(java.util.Base64.getUrlDecoder().decode(e1.split("\\.")[1]));
        events(other.sign(k2, "dpdp-event+jwt", ev));
        assertTrue(run().failedIds().contains("SIG-002"), "a key that is not in the bundle's key set");

        String rs = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"RS256\",\"kid\":\"cm-test-1\",\"typ\":\"dpdp-event+jwt\"}".getBytes());
        events(rs + "." + p[1] + "." + p[2]);
        assertTrue(run().failedIds().contains("SIG-001"));
    }
}
