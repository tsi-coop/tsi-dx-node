package org.tsicoop.dxnode.artefact;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.framework.NodeClock;
import org.tsicoop.dxnode.testsupport.MutableClock;

import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** UT-ART-06 and UT-ART-07 (SIG-004): timing claims with at most 300 s skew, and jti replay. */
class ClaimsValidatorTest {

    private static final ObjectMapper M = new ObjectMapper();
    private MutableClock clock;
    private long now;

    @BeforeEach void setUp() {
        clock = MutableClock.at("2026-11-27T10:00:00Z");
        NodeClock.set(clock);
        now = Instant.parse("2026-11-27T10:00:00Z").getEpochSecond();
    }
    @AfterEach void restore() { NodeClock.reset(); }

    private JsonNode claims(String jti, long iat, Long nbf, long exp) throws Exception {
        return M.readTree("{\"jti\":\"" + jti + "\",\"iat\":" + iat + (nbf != null ? ",\"nbf\":" + nbf : "") + ",\"exp\":" + exp + "}");
    }

    @Test
    void claims_validArtefact_isAccepted() throws Exception {
        assertDoesNotThrow(() -> new ClaimsValidator().check(claims("a", now, now, now + 600)));
    }

    @Test
    void claims_expired_isRefusedOnlyBeyondSkew() throws Exception {
        ClaimsValidator v = new ClaimsValidator();
        assertDoesNotThrow(() -> v.check(claims("inside", now - 600, null, now - 299)), "expired 299 s ago is within skew");
        ArtefactException e = assertThrows(ArtefactException.class, () -> v.check(claims("outside", now - 600, null, now - 301)));
        assertEquals("ERR_ARTEFACT_EXPIRED", e.code());
    }

    @Test
    void claims_notYetValid_andFutureIssued_areRefusedBeyondSkew() throws Exception {
        ClaimsValidator v = new ClaimsValidator();
        assertDoesNotThrow(() -> v.check(claims("nbf-ok", now, now + 299, now + 900)));
        assertThrows(ArtefactException.class, () -> v.check(claims("nbf-bad", now, now + 301, now + 900)));
        assertThrows(ArtefactException.class, () -> v.check(claims("iat-bad", now + 301, null, now + 900)));
    }

    @Test
    void claims_timeFollowsClock_notWallTime() throws Exception {
        ClaimsValidator v = new ClaimsValidator();
        JsonNode c = claims("t", now, null, now + 600);
        assertDoesNotThrow(() -> v.check(c));
        clock.advance(Duration.ofHours(1));
        ArtefactException e = assertThrows(ArtefactException.class, () -> v.check(claims("t2", now, null, now + 600)));
        assertEquals("ERR_ARTEFACT_EXPIRED", e.code());
    }

    @Test
    void claims_replayedJti_isRefused() throws Exception {
        ClaimsValidator v = new ClaimsValidator();
        v.check(claims("once", now, null, now + 600));
        ArtefactException e = assertThrows(ArtefactException.class, () -> v.check(claims("once", now, null, now + 600)));
        assertEquals("ERR_REPLAY_DETECTED", e.code());
    }

    @Test
    void claims_missingExpOrJti_isRefused() throws Exception {
        ClaimsValidator v = new ClaimsValidator();
        assertThrows(ArtefactException.class, () -> v.check(M.readTree("{\"jti\":\"x\"}")));
        assertThrows(ArtefactException.class, () -> v.check(M.readTree("{\"exp\":" + (now + 60) + "}")));
    }
}
