package org.tsicoop.dxnode.delivery;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.framework.NodeClock;
import org.tsicoop.dxnode.testsupport.MutableClock;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.*;

/** Spec UT-REL-08 and 09 (C9), the pure part: nested calls share one budget; the trace id is a validated token. Controlled clock. */
class DeadlineAndTraceTest {

    private MutableClock clock;

    @BeforeEach void setUp() { clock = MutableClock.at("2026-11-27T10:00:00Z"); NodeClock.set(clock); }
    @AfterEach void restore() { NodeClock.reset(); }

    /** UT-REL-08: a nested call inherits what is left of the budget and never exceeds the caller's deadline. */
    @Test
    void aNestedCall_getsTheRemainingBudget_notAFreshTimeout() {
        Deadline caller = Deadline.afterMillis(5_000);                 // the caller gives the whole piece of work 5 s
        assertEquals(4_900, caller.clamp(10_000), "the contract allows 10 s but only 5 s (less the return margin) is left");
        clock.advance(Duration.ofMillis(3_000));                       // the relay spends 3 s before forwarding
        assertEquals(1_900, caller.clamp(10_000), "the forwarded call gets what is left, not a new 10 s");
        assertTrue(caller.clamp(10_000) + 3_000 <= 5_000, "total never exceeds the original budget");
    }

    @Test
    void aShortContractTimeout_isStillRespected_whenTheBudgetIsLarger() {
        Deadline d = Deadline.afterMillis(60_000);
        assertEquals(2_000, d.clamp(2_000));
        assertFalse(d.limits(2_000), "the contract, not the deadline, is the limit");
        assertTrue(d.limits(120_000));
    }

    @Test
    void whenTheBudgetIsSpent_thereIsNothingLeftToCallWith() {
        Deadline d = Deadline.afterMillis(1_000);
        assertFalse(d.exhausted());
        clock.advance(Duration.ofMillis(950));
        assertTrue(d.exhausted(), "50 ms left is less than the return margin");
        clock.advance(Duration.ofMillis(5_000));
        assertTrue(d.exhausted());
        assertTrue(d.remainingMillis() < 0);
        assertTrue(d.clamp(10_000) >= 1, "clamp never returns zero or less");
    }

    @Test
    void anotherNodesBudget_isTurnedIntoThisNodesOwnDeadline() {
        // node B receives "4000 ms remaining" and forwards 500 ms later: it has 3500 ms, and sends that on, not a clock time
        Deadline atB = Deadline.afterMillis(4_000);
        clock.advance(Duration.ofMillis(500));
        assertEquals(3_500, atB.remainingMillis());
        Deadline atC = Deadline.afterMillis(atB.remainingMillis());
        assertEquals(3_500, atC.remainingMillis());
    }

    @Test
    void budget_isParsedStrictly() {
        assertNull(Deadline.parseBudget(null));
        assertEquals(3000L, Deadline.parseBudget(3000L));
        assertEquals(3000L, Deadline.parseBudget(3000.0));
        for (Object bad : new Object[]{0L, -5L, 600_001L, 1.5, "3000", true}) {
            assertThrows(IllegalArgumentException.class, () -> Deadline.parseBudget(bad), String.valueOf(bad));
        }
    }

    /** UT-REL-09 (pure part): the trace id is a token, kept as given, or made when absent. */
    @Test
    void trace_isKeptAsGiven_orMadeWhenAbsent_andRefusedWhenMalformed() {
        assertEquals("order-7731.step:2", Trace.normalize("order-7731.step:2"));
        assertNull(Trace.normalize(null));
        assertNull(Trace.normalize(""));
        assertEquals("t1", Trace.orNew("t1"));
        assertEquals(36, Trace.orNew(null).length(), "a UUID");
        assertNotEquals(Trace.orNew(null), Trace.orNew(null));
        for (String bad : new String[]{"has space", "semi;colon", "new\nline", "a".repeat(65), "<script>", "ravi@bank.example"}) {
            assertThrows(IllegalArgumentException.class, () -> Trace.normalize(bad), bad);
        }
        assertEquals("a".repeat(64), Trace.normalize("a".repeat(64)));
    }

    @Test
    void breaker_inconclusiveOutcome_releasesAHalfOpenTrial_withoutClosingIt() {
        CircuitBreaker cb = new CircuitBreaker(2, 60_000);
        cb.onFailure("p", "s"); cb.onFailure("p", "s");
        clock.advance(Duration.ofSeconds(61));
        assertDoesNotThrow(() -> cb.beforeCall("p", "s"));
        assertThrows(CircuitBreaker.OpenException.class, () -> cb.beforeCall("p", "s"));
        cb.onInconclusive("p", "s");
        assertDoesNotThrow(() -> cb.beforeCall("p", "s"), "the trial was released, so another may run");
        assertFalse(cb.snapshot().isEmpty(), "still tracked: it was not closed");
    }
}
