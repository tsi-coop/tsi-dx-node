package org.tsicoop.dxnode.protocol;

import java.util.Map;
import java.util.Set;

/**
 * The protocol error codes (spec 5.4). The standard set is closed; the node adds finer codes that each map onto one
 * of them, and one code that is node-only. A finer code is what the node reports locally; on the wire it goes out as
 * the standard code it maps to.
 */
public final class ErrorCodes {

    /** The closed standard set. */
    public static final Set<String> STANDARD = Set.of(
            "ERR_CM_NOT_REGISTERED", "ERR_INVALID_JWS_SIGNATURE", "ERR_NOTICE_HASH_MISMATCH", "ERR_ARTEFACT_EXPIRED",
            "ERR_REPLAY_DETECTED", "ERR_INVALID_HANDLE_FORMAT", "ERR_EVENT_CHAIN_BROKEN", "ERR_PROCESSOR_UNREACHABLE",
            "ERR_PII_IN_PAYLOAD", "ERR_BASIS_MISSING", "ERR_EXTENSION_UNSUPPORTED", "ERR_INVALID_REQUEST",
            "ERR_ROLE_NOT_PERMITTED");   // ROL-011 (30 Nov 2026)

    /** Node codes and the standard code each maps onto. */
    private static final Map<String, String> MAPPED = Map.ofEntries(
            Map.entry("ERR_UNKNOWN_CM", "ERR_CM_NOT_REGISTERED"),
            Map.entry("ERR_CM_SUSPENDED", "ERR_CM_NOT_REGISTERED"),
            Map.entry("ERR_PROCESSOR_UNCONFIRMED", "ERR_PROCESSOR_UNREACHABLE"),
            Map.entry("ERR_SHARE_NOT_CONSENTED", "ERR_INVALID_REQUEST"),      // SHR-002 names ERR_INVALID_REQUEST
            Map.entry("ERR_WITHDRAWAL_NOT_AUTHORISED", "ERR_INVALID_REQUEST"),
            // the node's code for a reply outside the contract's response schema (author, 27 Nov 2026)
            Map.entry("ERR_INVALID_RESPONSE", "ERR_INVALID_REQUEST"),
            // fail-closed registry states: no valid snapshot to route by, so the peer is, in effect, not registered
            Map.entry("ERR_REGISTRY_EXPIRED", "ERR_CM_NOT_REGISTERED"),
            Map.entry("ERR_REGISTRY_UNAVAILABLE", "ERR_CM_NOT_REGISTERED"));

    /** The codes the node holds, by name. */
    public static final String CM_NOT_REGISTERED = "ERR_CM_NOT_REGISTERED";
    public static final String UNKNOWN_CM = "ERR_UNKNOWN_CM";
    public static final String CM_SUSPENDED = "ERR_CM_SUSPENDED";
    public static final String REGISTRY_EXPIRED = "ERR_REGISTRY_EXPIRED";
    public static final String REGISTRY_UNAVAILABLE = "ERR_REGISTRY_UNAVAILABLE";
    public static final String INVALID_JWS_SIGNATURE = "ERR_INVALID_JWS_SIGNATURE";
    public static final String ARTEFACT_EXPIRED = "ERR_ARTEFACT_EXPIRED";
    public static final String REPLAY_DETECTED = "ERR_REPLAY_DETECTED";
    public static final String INVALID_REQUEST = "ERR_INVALID_REQUEST";
    public static final String INVALID_RESPONSE = "ERR_INVALID_RESPONSE";
    public static final String SHARE_NOT_CONSENTED = "ERR_SHARE_NOT_CONSENTED";
    public static final String PII_IN_PAYLOAD = "ERR_PII_IN_PAYLOAD";
    /** A call the role lock does not allow (ROL-011). Standard since 30 Nov 2026. */
    public static final String ROLE_NOT_PERMITTED = "ERR_ROLE_NOT_PERMITTED";
    /** Node-only: the time budget of a piece of work ran out (C9). The standard set has no timeout code. */
    public static final String DEADLINE_EXCEEDED = "ERR_DEADLINE_EXCEEDED";

    private ErrorCodes() {}

    public static boolean isKnown(String code) {
        return STANDARD.contains(code) || MAPPED.containsKey(code) || DEADLINE_EXCEEDED.equals(code);
    }

    /**
     * The standard code to put on the wire for a code the node holds: itself when standard, the mapped code for a finer
     * one, and {@code null} for the node-only code (or an unknown one), which has no standard form.
     */
    public static String standardFor(String code) {
        if (STANDARD.contains(code)) return code;
        return MAPPED.get(code);
    }
}
