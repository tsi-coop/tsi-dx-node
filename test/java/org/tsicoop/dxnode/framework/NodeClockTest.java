package org.tsicoop.dxnode.framework;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.testsupport.MutableClock;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Phase 0b: the clock seam. Time moves only when a test advances it. */
class NodeClockTest {

    @AfterEach void restore() { NodeClock.reset(); }

    @Test
    void nodeClock_followsInstalledClock_andAdvancesOnlyOnRequest() {
        MutableClock c = MutableClock.at("2026-11-27T10:00:00Z");
        NodeClock.set(c);
        long t0 = NodeClock.millis();
        assertEquals(t0, NodeClock.millis(), "time must not move by itself");
        c.advance(Duration.ofMinutes(10));
        assertEquals(t0 + 600_000L, NodeClock.millis());
    }

    @Test
    void nodeClock_timestampAfterMillis_isRelativeToInstalledClock() {
        NodeClock.set(MutableClock.at("2026-11-27T10:00:00Z"));
        assertEquals(NodeClock.millis() + 30_000L, NodeClock.timestampAfterMillis(30_000L).getTime());
    }

    @Test
    void nodeClock_reset_returnsToSystemTime() {
        NodeClock.set(MutableClock.at("2000-01-01T00:00:00Z"));
        NodeClock.reset();
        assertTrue(Math.abs(System.currentTimeMillis() - NodeClock.millis()) < 5_000L);
    }
}
