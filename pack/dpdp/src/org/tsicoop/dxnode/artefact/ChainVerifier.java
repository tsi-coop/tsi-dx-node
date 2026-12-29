package org.tsicoop.dxnode.artefact;

import org.tsicoop.dxnode.protocol.ErrorCodes;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Offline check of the artefact layer of an audit bundle: the signatures (EdDSA and ES256 only, the key taken from
 * the bundle's own key set), JCS canonical payloads, the consent artefact's time window, the event chain (sequence,
 * previous-event hash, binding to the artefact), the legal state path, and the erasure receipt chain.
 *
 * <p>Each finding carries the requirement id of the spec it exercises (SIG-001 to 004, PCA-001, EVT-001, EVT-002,
 * STA-001, RCP-001, RCP-003), the same ids as the reference verifier in the spec repository. A broken chain or
 * receipt order carries {@link #CODE_CHAIN_BROKEN}.
 *
 * <p>Deliberately not here: JSON Schema validation of the artefacts, relay attestations, rights and sharing packs,
 * lifecycle transfers, compromised-key anchoring, and fiduciary withdrawal requests. PCA-001 is only the rule that a
 * PCA carries no lifecycle {@code status}; RCP-001 is only the receipt-to-request binding and the rule that a full
 * erasure lists no legal hold. The bundle is trusted for nothing but the key set it names, so the caller must have
 * obtained that key set out of band.
 */
public final class ChainVerifier {

    public static final String CODE_CHAIN_BROKEN = "ERR_EVENT_CHAIN_BROKEN";
    private static final long SKEW = ClaimsValidator.MAX_SKEW_SECONDS;
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    /** One check and its outcome. {@code code} is set on a failure. */
    public static final class Finding {
        public final String id, message, code;
        public final boolean ok;
        Finding(String id, boolean ok, String message, String code) { this.id = id; this.ok = ok; this.message = message; this.code = ok ? null : code; }
        @Override public String toString() { return (ok ? "PASS " : "FAIL ") + "[" + id + "] " + message; }
    }

    public static final class Result {
        public final List<Finding> findings = new ArrayList<>();
        void add(String id, boolean ok, String msg) { findings.add(new Finding(id, ok, msg, ok ? null : codeFor(id))); }
        public Set<String> failedIds() { Set<String> s = new LinkedHashSet<>(); for (Finding f : findings) if (!f.ok) s.add(f.id); return s; }
        public Set<String> checkedIds() { Set<String> s = new LinkedHashSet<>(); for (Finding f : findings) s.add(f.id); return s; }
        public boolean ok() { return failedIds().isEmpty(); }
        public String firstFailureCode() { for (Finding f : findings) if (!f.ok) return f.code; return null; }
    }

    private static String codeFor(String id) {
        switch (id) {
            case "EVT-001": case "EVT-002": case "STA-001": case "RCP-003": return CODE_CHAIN_BROKEN;
            case "SIG-004": return ErrorCodes.ARTEFACT_EXPIRED;
            case "SIG-001": case "SIG-002": case "SIG-003": return ErrorCodes.INVALID_JWS_SIGNATURE;
            default: return ErrorCodes.INVALID_REQUEST;
        }
    }

    private ChainVerifier() {}

    /** @param nowSeconds the time to judge by; the bundle's {@code verify_at} is used when this is null. */
    public static Result verify(JsonNode bundle, Long nowSeconds) {
        Result res = new Result();
        long now = nowSeconds != null ? nowSeconds : bundle.hasNonNull("verify_at") ? Instant.parse(bundle.get("verify_at").asText()).getEpochSecond() : Instant.now().getEpochSecond();
        Map<String, PublicKey> keys = new HashMap<>();
        JsonNode jwks = bundle.path("jwks").path("keys");
        if (jwks.isArray()) for (JsonNode k : jwks) {
            try { if (k.hasNonNull("kid")) keys.put(k.get("kid").asText(), Jwk.fromJwk(k)); } catch (ArtefactException ignored) { /* an unusable key is simply not a key */ }
        }
        KeyResolver resolver = keys::get;

        // the time the consent is judged at: a terminal record is judged at its last pre-expiry event (spec 4.3)
        List<JsonNode> raw = new ArrayList<>();
        for (JsonNode j : bundle.path("events")) { JsonNode p = peek(j.asText()); if (p != null) raw.add(p); }
        long tExp = now;
        if (!raw.isEmpty()) {
            JsonNode last = raw.get(raw.size() - 1);
            String lt = last.path("type").asText();
            boolean superseded = "UPDATED".equals(lt) && last.path("details").hasNonNull("superseded_by");
            if ("WITHDRAWN".equals(lt) || "EXPIRED".equals(lt) || superseded) {
                JsonNode pre = null;
                for (JsonNode e : raw) if (!"EXPIRED".equals(e.path("type").asText())) pre = e;
                if (pre != null && pre.path("iat").isIntegralNumber()) tExp = Math.min(now, pre.get("iat").asLong());
            }
        }

        String pcaJws = bundle.path("pca_jws").asText(null);
        JsonNode pca = check(res, "PCA", pcaJws, resolver, "dpdp-pca+jwt");
        if (pca != null) {
            res.add("PCA-001", !pca.has("status"), "PCA carries no lifecycle status (a PCA is immutable)");
            String host = host(pca.path("iss").asText(""));
            res.add("SIG-002", host != null && host.equals(pca.path("consent_manager").path("domain").asText(null)), "PCA iss host matches consent_manager.domain");
            boolean ok = pca.path("nbf").asLong(0) <= now + SKEW && pca.path("iat").asLong(0) <= now + SKEW && tExp - SKEW < pca.path("exp").asLong(0);
            res.add("SIG-004", ok, "PCA within nbf, iat and exp (skew " + SKEW + "s)");
            res.add("SIG-004", pca.path("nbf").asLong(0) <= pca.path("exp").asLong(0), "PCA nbf <= exp");
        }

        // ---- event chain
        String prevJws = null; JsonNode prev = null; boolean stateOk = true;
        List<JsonNode> evs = new ArrayList<>(); List<String> evJws = new ArrayList<>();
        int i = 0;
        for (JsonNode jn : bundle.path("events")) {
            i++;
            String jws = jn.asText();
            evJws.add(jws);
            JsonNode ev = check(res, "event[" + i + "]", jws, resolver, "dpdp-event+jwt");
            if (ev == null) { evs.add(null); continue; }
            boolean chain = ev.path("seq").asInt(-1) == i && (prevJws == null ? ev.path("prev_event_sha256").isNull() || !ev.has("prev_event_sha256")
                    : prevJws != null && sha(prevJws).equals(ev.path("prev_event_sha256").asText(null)));
            res.add("EVT-001", chain, "event[" + i + "] seq and previous-event hash");
            if (pca != null) res.add("EVT-001", ev.path("artefact_id").asText("").equals(pca.path("artefact_id").asText(null)) && sha(pcaJws).equals(ev.path("pca_sha256").asText(null)), "event[" + i + "] binds to this PCA");
            String type = ev.path("type").asText("");
            if (prev != null && isTerminal(prev.path("type").asText())) { stateOk = false; res.add("STA-001", false, "event[" + i + "] " + type + " follows terminal " + prev.path("type").asText()); }
            if (prev == null && !type.equals("GRANTED") && !type.equals("DENIED")) { stateOk = false; res.add("STA-001", false, "first event is " + type + ", expected GRANTED or DENIED"); }
            prevJws = jws; prev = ev; evs.add(ev);
        }
        if (!evs.isEmpty() && stateOk) res.add("STA-001", true, "event sequence is a legal state path");

        // ---- erasure request and receipts
        JsonNode er = bundle.path("erasure_request");
        if (er.isObject()) {
            JsonNode ch = er.path("chain_head");
            if (ch.isObject()) {
                int seq = ch.path("seq").asInt(0);
                boolean ok = seq >= 1 && seq <= evJws.size() && sha(evJws.get(seq - 1)).equals(ch.path("hash").asText(null));
                res.add("EVT-002", ok, "erasure request chain_head (seq " + seq + ") matches the event at that seq");
            }
        }
        List<String> receipts = new ArrayList<>();
        if (bundle.path("receipts").isArray()) for (JsonNode r : bundle.get("receipts")) receipts.add(r.asText());
        else if (bundle.hasNonNull("receipt_jws")) receipts.add(bundle.get("receipt_jws").asText());
        String prevR = null; boolean finalSeen = false; int n = 0;
        for (String rj : receipts) {
            n++;
            JsonNode rc = check(res, "receipt[" + n + "]", rj, resolver, "dpdp-receipt+jwt");
            if (rc == null) continue;
            if (er.isObject()) res.add("RCP-001", rc.path("erasure_request_id").asText("").equals(er.path("erasure_request_id").asText(null))
                    && rc.path("artefact_id").asText("").equals(er.path("artefact_id").asText(null)), "receipt[" + n + "] references the erasure request and artefact");
            boolean full = "COMPLETED_FULL".equals(rc.path("erasure_status").asText());
            boolean holds = rc.path("retained_under_legal_hold").isArray() && rc.get("retained_under_legal_hold").size() > 0;
            res.add("RCP-001", !(full && holds), "receipt[" + n + "] a full erasure lists no legal hold");
            boolean chain = rc.path("receipt_seq").asInt(-1) == n && (prevR == null ? !rc.hasNonNull("prev_receipt_sha256")
                    : sha(prevR).equals(rc.path("prev_receipt_sha256").asText(null))) && !finalSeen;
            res.add("RCP-003", chain, "receipt[" + n + "] sequence, previous-receipt hash, and not after a final receipt");
            finalSeen = finalSeen || !"INCOMPLETE_PROCESSOR_UNCONFIRMED".equals(rc.path("erasure_status").asText());
            prevR = rj;
        }
        // relay attestations: only their signatures belong to the artefact layer
        int a = 0;
        if (bundle.path("relay_attestations").isArray()) for (JsonNode aj : bundle.get("relay_attestations")) { a++; check(res, "relay[" + a + "]", aj.asText(), resolver, "dpdp-relay+jwt"); }
        return res;
    }

    private static boolean isTerminal(String t) { return t.equals("DENIED") || t.equals("WITHDRAWN") || t.equals("EXPIRED"); }

    /** SIG-001 (algorithm), SIG-002 (header, key, signature), SIG-003 (canonical payload). Returns the payload, or null. */
    private static JsonNode check(Result res, String label, String jws, KeyResolver keys, String typ) {
        JsonNode header, payload; byte[] payloadBytes;
        try {
            String[] p = jws.split("\\.", -1);
            header = MAPPER.readTree(B64D.decode(p[0]));
            payloadBytes = B64D.decode(p[1]);
            payload = MAPPER.readTree(payloadBytes);
            if (p.length != 3 || !header.isObject()) throw new IllegalArgumentException();
        } catch (Exception e) { res.add("SIG-002", false, label + ": not a parseable compact JWS"); return null; }
        String alg = header.path("alg").asText(null);
        if (!Jws.EDDSA.equals(alg) && !Jws.ES256.equals(alg)) { res.add("SIG-001", false, label + ": alg " + alg + " is not allowed (EdDSA and ES256 only)"); return null; }
        res.add("SIG-001", true, label + ": alg " + alg);
        if (!header.hasNonNull("kid") || !typ.equals(header.path("typ").asText(null))) { res.add("SIG-002", false, label + ": header lacks kid or typ is not " + typ); return null; }
        try { Jws.verify(jws, keys); }
        catch (ArtefactException e) { res.add("SIG-002", false, label + ": " + e.getMessage()); return null; }
        res.add("SIG-002", true, label + ": signature valid (kid " + header.get("kid").asText() + ")");
        boolean canon;
        try { canon = java.util.Arrays.equals(Jcs.canonicalBytes(payload), payloadBytes); } catch (ArtefactException e) { canon = false; }
        res.add("SIG-003", canon, label + ": payload is " + (canon ? "" : "NOT ") + "RFC 8785 canonical");
        return payload;
    }

    private static JsonNode peek(String jws) {
        try { return MAPPER.readTree(B64D.decode(jws.split("\\.")[1])); } catch (Exception e) { return null; }
    }

    private static String host(String iss) { try { return URI.create(iss).getHost(); } catch (Exception e) { return null; } }

    static String sha(String s) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(); for (byte b : d) sb.append(String.format("%02x", b)); return sb.toString();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }
}
