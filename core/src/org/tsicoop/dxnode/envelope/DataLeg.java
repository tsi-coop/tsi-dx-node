package org.tsicoop.dxnode.envelope;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.Iterator;
import java.util.Set;
import java.util.regex.Pattern;

import static org.tsicoop.dxnode.envelope.EnvelopeException.*;

/**
 * The data-leg message a fiduciary sends a processor (spec 5.2):
 * <pre>
 * { "dpdp_ref": { "basis": { "type": "CONSENT", "artefact_id": "pca_..." },
 *                 "subject_ref": { "scheme": "CM_TOKEN", "id": "sub_..." },
 *                 "purpose_code": "..." },
 *   "payload": { ...business fields... } }
 * </pre>
 * The subject is the opaque subject token and never the consent handle (DL-003). The check is positive: the scheme
 * must be CM_TOKEN or FID_ID and the id must match {@code ^sub_[0-9a-f]{12,64}$}. A handle
 * ({@code <alias>@<cm_domain>}) cannot match that pattern, so it is refused without trying to recognise handles by
 * their shape. Every failure is ERR_INVALID_REQUEST; ERR_INVALID_HANDLE_FORMAT is for handle resolution only.
 */
public final class DataLeg {

    private static final ObjectMapper M = new ObjectMapper();
    private static final Pattern TOKEN = Pattern.compile("^sub_[0-9a-f]{12,64}$");
    private static final Set<String> SCHEMES = Set.of("CM_TOKEN", "FID_ID");
    private static final Set<String> TOP = Set.of("dpdp_ref", "payload");

    private DataLeg() {}

    public static void validate(JsonNode m) throws EnvelopeException {
        if (m == null || !m.isObject()) throw new EnvelopeException(INVALID_REQUEST, "The message must be a JSON object.");
        JsonNode ref = m.get("dpdp_ref");
        // A message with no dpdp_ref at all (for example the old top-level shape) is reported as a missing basis.
        if (ref == null || !ref.isObject()) throw new EnvelopeException(BASIS_MISSING, "dpdp_ref is required.");
        for (Iterator<String> it = m.fieldNames(); it.hasNext(); ) {
            String f = it.next();
            if (!TOP.contains(f)) throw new EnvelopeException(INVALID_REQUEST, "Unknown top-level field '" + f + "'; a data-leg message is dpdp_ref and payload.");
        }
        JsonNode basis = ref.get("basis");
        if (basis == null || !basis.isObject() || !"CONSENT".equals(basis.path("type").asText())
                || !basis.hasNonNull("artefact_id") || basis.get("artefact_id").asText().isEmpty()) {
            throw new EnvelopeException(BASIS_MISSING, "dpdp_ref.basis must name a CONSENT artefact.");
        }
        JsonNode subject = ref.get("subject_ref");
        if (subject == null || !subject.isObject()) throw new EnvelopeException(INVALID_REQUEST, "dpdp_ref.subject_ref is required.");
        String scheme = subject.path("scheme").asText(), id = subject.path("id").asText();
        if (!SCHEMES.contains(scheme)) throw new EnvelopeException(INVALID_REQUEST, "subject_ref.scheme must be CM_TOKEN or FID_ID.");
        if (!TOKEN.matcher(id).matches()) throw new EnvelopeException(INVALID_REQUEST, "subject_ref.id must be a subject token (sub_ and 12 to 64 hex digits), never a handle.");
        if (!ref.hasNonNull("purpose_code") || ref.get("purpose_code").asText().isEmpty()) throw new EnvelopeException(INVALID_REQUEST, "dpdp_ref.purpose_code is required.");
        if (!m.path("payload").isObject()) throw new EnvelopeException(INVALID_REQUEST, "payload must be an object.");
    }

    public static void validate(String json) throws EnvelopeException {
        try { validate(M.readTree(json)); }
        catch (EnvelopeException e) { throw e; }
        catch (Exception e) { throw new EnvelopeException(INVALID_REQUEST, "Not JSON: " + e.getMessage()); }
    }
}
