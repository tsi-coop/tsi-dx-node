package org.tsicoop.dxnode.artefact;

import com.fasterxml.jackson.databind.JsonNode;
import org.tsicoop.dxnode.framework.NodeClock;

import java.util.HashMap;
import java.util.Map;

/**
 * Timing and replay rules for verified artefacts (SIG-004): {@code nbf}, {@code exp} and {@code iat}
 * are enforced with at most 300 seconds of skew, and a {@code jti} is accepted once.
 * Time comes from {@link NodeClock}. The replay cache is in memory; a persistent one is needed
 * before production (a restart must not forget seen ids within their validity).
 */
public final class ClaimsValidator {

    public static final long MAX_SKEW_SECONDS = 300;

    private final Map<String, Long> seenJti = new HashMap<>();   // jti -> expiry (epoch seconds)

    public synchronized void check(JsonNode claims) throws ArtefactException {
        long now = NodeClock.millis() / 1000;
        Long exp = number(claims, "exp"), nbf = number(claims, "nbf"), iat = number(claims, "iat");
        if (exp == null) throw new ArtefactException(ArtefactException.INVALID_REQUEST, "exp is required.");
        if (now > exp + MAX_SKEW_SECONDS) throw new ArtefactException(ArtefactException.ARTEFACT_EXPIRED, "Artefact has expired.");
        if (nbf != null && now + MAX_SKEW_SECONDS < nbf) throw new ArtefactException(ArtefactException.ARTEFACT_EXPIRED, "Artefact is not yet valid.");
        if (iat != null && iat > now + MAX_SKEW_SECONDS) throw new ArtefactException(ArtefactException.ARTEFACT_EXPIRED, "Artefact was issued in the future.");

        if (!claims.hasNonNull("jti")) throw new ArtefactException(ArtefactException.INVALID_REQUEST, "jti is required.");
        seenJti.values().removeIf(e -> e + MAX_SKEW_SECONDS < now);
        String jti = claims.get("jti").asText();
        if (seenJti.putIfAbsent(jti, exp) != null) throw new ArtefactException(ArtefactException.REPLAY_DETECTED, "jti already used.");
    }

    private static Long number(JsonNode n, String f) throws ArtefactException {
        if (!n.has(f)) return null;
        if (!n.get(f).isNumber()) throw new ArtefactException(ArtefactException.INVALID_REQUEST, f + " must be a number.");
        return n.get(f).asLong();
    }
}
