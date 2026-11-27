package org.tsicoop.dxnode.envelope;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.util.Iterator;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import static org.tsicoop.dxnode.envelope.EnvelopeException.*;

/**
 * The envelope every profile message body carries, on both lanes (spec 5.2):
 * <pre>
 * { "dpdp": "1.0", "service": "...", "message_id": "uuid", "correlation_id": "uuid", "sent_at": "...",
 *   "pack": "lifecycle/1",            // optional
 *   "artefacts": [ "&lt;compact JWS&gt;" ], "body": { ... } }
 * </pre>
 * Artefacts travel in {@code artefacts[]}, never inside {@code body}. A {@code pack} the receiver does not support
 * is answered with ERR_EXTENSION_UNSUPPORTED; a supported pack may add fields; without a declared pack any unknown
 * field is refused. The node binding carries no DPDP-* headers: service and pack come from this signed body.
 */
public final class Envelope {

    private static final ObjectMapper M = new ObjectMapper();
    private static final Set<String> CORE = Set.of("dpdp", "service", "message_id", "correlation_id", "sent_at", "pack", "artefacts", "body");
    private static final Pattern VERSION = Pattern.compile("^1\\.[0-9]+$");
    private static final Pattern PACK = Pattern.compile("^[a-z][a-z0-9-]*/[0-9]+$");
    private static final Pattern COMPACT_JWS = Pattern.compile("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$");

    private Envelope() {}

    /** @param supportedPacks the packs this node can handle, for example {@code "lifecycle/1"} */
    public static void validate(JsonNode m, Set<String> supportedPacks) throws EnvelopeException {
        if (m == null || !m.isObject()) throw new EnvelopeException(INVALID_REQUEST, "The message must be a JSON object.");

        String pack = null;
        if (m.has("pack")) {
            if (!m.get("pack").isTextual() || !PACK.matcher(m.get("pack").asText()).matches())
                throw new EnvelopeException(INVALID_REQUEST, "pack must look like name/version.");
            pack = m.get("pack").asText();
            if (!supportedPacks.contains(pack)) throw new EnvelopeException(EXTENSION_UNSUPPORTED, "Pack " + pack + " is not supported.");
        }
        if (pack == null) {
            for (Iterator<String> it = m.fieldNames(); it.hasNext(); ) {
                String f = it.next();
                if (!CORE.contains(f)) throw new EnvelopeException(INVALID_REQUEST, "Unknown field '" + f + "' and no pack declared.");
            }
        }
        if (!text(m, "dpdp") || !VERSION.matcher(m.get("dpdp").asText()).matches()) throw new EnvelopeException(INVALID_REQUEST, "dpdp must be a 1.x version.");
        if (!text(m, "service")) throw new EnvelopeException(INVALID_REQUEST, "service is required.");
        uuid(m, "message_id");
        uuid(m, "correlation_id");
        if (!text(m, "sent_at")) throw new EnvelopeException(INVALID_REQUEST, "sent_at is required.");
        try { Instant.parse(m.get("sent_at").asText()); } catch (Exception e) { throw new EnvelopeException(INVALID_REQUEST, "sent_at must be an ISO-8601 instant."); }
        if (!m.path("artefacts").isArray()) throw new EnvelopeException(INVALID_REQUEST, "artefacts must be an array.");
        for (JsonNode a : m.get("artefacts")) {
            if (!a.isTextual() || !COMPACT_JWS.matcher(a.asText()).matches()) throw new EnvelopeException(INVALID_REQUEST, "artefacts[] holds compact JWS strings only.");
        }
        if (!m.path("body").isObject()) throw new EnvelopeException(INVALID_REQUEST, "body must be an object.");
    }

    public static void validate(String json, Set<String> supportedPacks) throws EnvelopeException {
        try { validate(M.readTree(json), supportedPacks); }
        catch (EnvelopeException e) { throw e; }
        catch (Exception e) { throw new EnvelopeException(INVALID_REQUEST, "Not JSON: " + e.getMessage()); }
    }

    /** The JSON Schema stored on the DPDP-ARTEFACTS contract: an envelope with an empty, closed body (a CM carries artefacts, never data). */
    public static String artefactsContractSchema() {
        return "{\"$schema\":\"http://json-schema.org/draft-07/schema#\",\"type\":\"object\",\"additionalProperties\":false,"
             + "\"required\":[\"dpdp\",\"service\",\"message_id\",\"correlation_id\",\"sent_at\",\"artefacts\",\"body\"],"
             + "\"properties\":{\"dpdp\":{\"type\":\"string\",\"pattern\":\"^1\\\\.[0-9]+$\"},\"service\":{\"type\":\"string\",\"minLength\":1},"
             + "\"message_id\":{\"type\":\"string\"},\"correlation_id\":{\"type\":\"string\"},\"sent_at\":{\"type\":\"string\"},"
             + "\"artefacts\":{\"type\":\"array\",\"items\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9_-]+\\\\.[A-Za-z0-9_-]+\\\\.[A-Za-z0-9_-]+$\"}},"
             + "\"body\":{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{}}}}";
    }

    private static boolean text(JsonNode m, String f) { return m.hasNonNull(f) && m.get(f).isTextual() && !m.get(f).asText().isEmpty(); }

    private static void uuid(JsonNode m, String f) throws EnvelopeException {
        try { UUID.fromString(m.path(f).asText()); } catch (Exception e) { throw new EnvelopeException(INVALID_REQUEST, f + " must be a UUID."); }
    }
}
