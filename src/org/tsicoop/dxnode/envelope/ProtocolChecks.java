package org.tsicoop.dxnode.envelope;

import org.json.simple.JSONObject;
import org.tsicoop.dxnode.profile.SystemContracts;

import java.nio.charset.StandardCharsets;
import java.util.Set;

/**
 * The protocol-shape check both lanes run on a JSON payload, outbound and inbound, before the contract's own
 * schema: a profile (system) contract's message must be a valid envelope; a data contract's must be a data-leg
 * message with an opaque subject. CSV data contracts are outside the data-leg message format and are not checked here.
 */
public final class ProtocolChecks {

    /** Packs this node understands. None yet: a message that declares one is answered ERR_EXTENSION_UNSUPPORTED. */
    private static final Set<String> SUPPORTED_PACKS = Set.of();

    private ProtocolChecks() {}

    /** @throws IllegalArgumentException with a "Contract Violation" message that starts with the protocol code */
    public static void check(byte[] data, String format, JSONObject metadata) {
        if (!"json".equalsIgnoreCase(format)) return;
        String json = new String(data, StandardCharsets.UTF_8);
        try {
            if (SystemContracts.isSystem(metadata)) Envelope.validate(json, SUPPORTED_PACKS);
            else DataLeg.validate(json);
        } catch (EnvelopeException e) {
            throw new IllegalArgumentException("Contract Violation: " + e.getMessage());
        }
    }
}
