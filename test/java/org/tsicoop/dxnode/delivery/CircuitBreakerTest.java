package org.tsicoop.dxnode.delivery;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.framework.NodeClock;
import org.tsicoop.dxnode.testsupport.MutableClock;

import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Spec UT-REL-06 and 07 (C8): the breaker is per (partner, service); half-open lets one trial through. Controlled clock. */
class CircuitBreakerTest {

    private MutableClock clock;
    private CircuitBreaker cb;

    @BeforeEach void setUp() { clock = MutableClock.at("2026-11-27T10:00:00Z"); NodeClock.set(clock); cb = new CircuitBreaker(5, 60_000); }
    @AfterEach void restore() { NodeClock.reset(); }

    private void fail(String partner, String service, int times) { for (int i = 0; i < times; i++) cb.onFailure(partner, service); }

    private boolean allowed(String partner, String service) {
        try { cb.beforeCall(partner, service); return true; } catch (CircuitBreaker.OpenException e) { return false; }
    }

    /** UT-REL-06: a failing service opens only its own breaker. */
    @Test
    void aFailingService_opensOnlyItsOwnBreaker_notThePartnersOtherServices() {
        fail("cm-b", "withdraw", 5);
        assertFalse(allowed("cm-b", "withdraw"), "the failing service is refused");
        assertTrue(allowed("cm-b", "relay"), "another service on the same partner still works");
        assertTrue(allowed("cm-c", "withdraw"), "the same service on another partner still works");
    }

    @Test
    void breaker_opensAtTheThreshold_notBefore() {
        fail("p", "s", 4);
        assertTrue(allowed("p", "s"));
        cb.onFailure("p", "s");
        assertFalse(allowed("p", "s"));
    }

    @Test
    void failuresMustBeConsecutive_anAnsweredCallResetsTheCount() {
        fail("p", "s", 4);
        cb.onAnswered("p", "s");
        fail("p", "s", 4);
        assertTrue(allowed("p", "s"), "4 + answered + 4 is never 5 in a row");
        assertTrue(cb.snapshot().stream().noneMatch(x -> x.state != CircuitBreaker.State.CLOSED));
    }

    /** UT-REL-07: after the cooldown exactly one trial goes through; success closes it. */
    @Test
    void afterTheCooldown_oneTrialIsAllowed_andSuccessClosesTheBreaker() {
        fail("p", "s", 5);
        clock.advance(Duration.ofSeconds(59));
        assertFalse(allowed("p", "s"), "still cooling down");
        clock.advance(Duration.ofSeconds(2));
        assertTrue(allowed("p", "s"), "the trial");
        assertFalse(allowed("p", "s"), "a second call while the trial is in flight is refused");
        cb.onAnswered("p", "s");
        assertTrue(allowed("p", "s"));
        assertTrue(allowed("p", "s"), "closed again: calls flow");
        assertTrue(cb.snapshot().isEmpty());
    }

    @Test
    void aFailedTrial_opensTheBreakerAgain_forAFullCooldown() {
        fail("p", "s", 5);
        clock.advance(Duration.ofSeconds(61));
        assertTrue(allowed("p", "s"));
        cb.onFailure("p", "s");
        assertFalse(allowed("p", "s"));
        clock.advance(Duration.ofSeconds(59));
        assertFalse(allowed("p", "s"), "a new cooldown started at the failed trial");
        clock.advance(Duration.ofSeconds(2));
        assertTrue(allowed("p", "s"));
    }

    @Test
    void aTrialThatNeverReports_doesNotBlockTheBreakerForEver() {
        fail("p", "s", 5);
        clock.advance(Duration.ofSeconds(61));
        assertTrue(allowed("p", "s"));
        assertFalse(allowed("p", "s"));
        clock.advance(Duration.ofSeconds(61));
        assertTrue(allowed("p", "s"), "the lost trial times out and another is allowed");
    }

    @Test
    void refusal_saysHowLongToWait() {
        fail("p", "s", 5);
        clock.advance(Duration.ofSeconds(20));
        CircuitBreaker.OpenException e = assertThrows(CircuitBreaker.OpenException.class, () -> cb.beforeCall("p", "s"));
        assertEquals(40, e.retryAfterSeconds);
        assertTrue(e.getMessage().contains("Circuit open for service s on partner p"), e.getMessage());
    }

    @Test
    void snapshot_showsClosedWithFailures_open_andHalfOpen() {
        fail("p", "closed", 2);
        fail("p", "open", 5);
        fail("p", "half", 5);
        clock.advance(Duration.ofSeconds(30));
        fail("p", "open", 0);
        // "half" opened at t0, "open" at t0 too; move only "half" past its cooldown by re-failing "open" later
        cb.onFailure("p", "open");                       // already open: restarts its cooldown at t0+30
        clock.advance(Duration.ofSeconds(35));           // t0+65: "half" is past 60 s, "open" (opened at t0+30) is not
        List<CircuitBreaker.Snapshot> s = cb.snapshot();
        assertEquals(3, s.size());
        assertEquals(CircuitBreaker.State.CLOSED, s.stream().filter(x -> x.service.equals("closed")).findFirst().get().state);
        assertEquals(2, s.stream().filter(x -> x.service.equals("closed")).findFirst().get().consecutiveFailures);
        assertEquals(CircuitBreaker.State.OPEN, s.stream().filter(x -> x.service.equals("open")).findFirst().get().state);
        assertEquals(CircuitBreaker.State.HALF_OPEN, s.stream().filter(x -> x.service.equals("half")).findFirst().get().state);
        assertTrue(s.stream().filter(x -> x.service.equals("open")).findFirst().get().retryAtMillis > clock.millis());
    }

    @Test
    void reset_closesABreakerByHand() {
        fail("p", "s", 5);
        assertFalse(allowed("p", "s"));
        cb.reset("p", "s");
        assertTrue(allowed("p", "s"));
        cb.reset("p", "never-seen");
    }
}
