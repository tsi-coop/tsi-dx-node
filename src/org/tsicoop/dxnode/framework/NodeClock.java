package org.tsicoop.dxnode.framework;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;

/**
 * The single source of "now" for protocol decisions: the peer signature window, replay freshness,
 * retry scheduling, nonce expiry and the circuit breaker. In production it is the system clock.
 * Tests install a controllable {@link Clock} with {@link #set(Clock)} so time can be advanced
 * without sleeping, and call {@link #reset()} afterwards.
 *
 * Elapsed-time measurements (call durations in audit rows) and database-defaulted audit timestamps
 * deliberately keep using the system clock.
 */
public final class NodeClock {

    private static volatile Clock clock = Clock.systemUTC();

    private NodeClock() {}

    public static long millis() { return clock.millis(); }

    public static Instant now() { return clock.instant(); }

    public static Timestamp timestamp() { return Timestamp.from(clock.instant()); }

    /** A timestamp the given number of milliseconds after now. */
    public static Timestamp timestampAfterMillis(long millis) { return Timestamp.from(clock.instant().plusMillis(millis)); }

    public static void set(Clock c) { clock = c; }

    public static void reset() { clock = Clock.systemUTC(); }
}
