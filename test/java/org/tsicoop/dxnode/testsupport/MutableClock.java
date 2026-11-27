package org.tsicoop.dxnode.testsupport;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

/** A clock tests control: starts at a fixed instant and moves only when told to. Tests never sleep. */
public final class MutableClock extends Clock {

    private Instant now;

    public MutableClock(Instant start) { this.now = start; }

    public static MutableClock at(String isoInstant) { return new MutableClock(Instant.parse(isoInstant)); }

    public synchronized void advance(Duration d) { now = now.plus(d); }

    @Override public ZoneId getZone() { return ZoneOffset.UTC; }
    @Override public Clock withZone(ZoneId zone) { return this; }
    @Override public synchronized Instant instant() { return now; }
}
