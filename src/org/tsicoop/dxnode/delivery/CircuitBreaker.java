package org.tsicoop.dxnode.delivery;

import org.tsicoop.dxnode.framework.NodeClock;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * A circuit breaker per (partner node, service) (C8). A service that keeps failing on a partner stops being called, so
 * callers fail fast, while the partner's other services are untouched: each service has its own breaker.
 *
 * <pre>
 *   CLOSED     calls go through; consecutive failures are counted
 *   OPEN       after {@code threshold} consecutive failures: calls are refused until the cooldown has passed
 *   HALF_OPEN  after the cooldown exactly one trial call is let through; success closes the breaker,
 *              failure opens it again for another cooldown
 * </pre>
 * A "service" is the contract a call is made under. What counts as a failure is decided by the caller (the partner did not
 * answer, timed out, or answered with a server error); an answer that refuses the request is not a failure of the service.
 * State is in memory and per process (a documented limit). Time comes from {@link NodeClock}.
 */
public final class CircuitBreaker {

    public enum State { CLOSED, OPEN, HALF_OPEN }

    /** Refusal to call because the breaker is open. */
    public static final class OpenException extends Exception {
        public final long retryAfterSeconds;
        OpenException(String partner, String service, long retryAfterSeconds) {
            super("Circuit open for service " + service + " on partner " + partner
                    + ": too many consecutive failures. Retry in about " + retryAfterSeconds + " s.");
            this.retryAfterSeconds = retryAfterSeconds;
        }
    }

    /** One row of the console view. */
    public static final class Snapshot {
        public final String partner, service;
        public final State state;
        public final int consecutiveFailures;
        public final long openedAtMillis, retryAtMillis;
        Snapshot(String partner, String service, State state, int failures, long openedAt, long retryAt) {
            this.partner = partner; this.service = service; this.state = state; this.consecutiveFailures = failures;
            this.openedAtMillis = openedAt; this.retryAtMillis = retryAt;
        }
    }

    private static final class Entry {
        int failures; boolean open; long openedAt; boolean trialInFlight; long trialStartedAt;
    }

    private final int threshold;
    private final long cooldownMillis;
    private final Map<String, Entry> entries = new HashMap<>();

    public CircuitBreaker(int threshold, long cooldownMillis) { this.threshold = threshold; this.cooldownMillis = cooldownMillis; }

    private static String key(String partner, String service) { return partner + "\u0000" + service; }

    /** Call before a call is made. Returns normally when it may go ahead; if the breaker is half-open this claims the single trial. */
    public synchronized void beforeCall(String partner, String service) throws OpenException {
        Entry e = entries.get(key(partner, service));
        if (e == null || !e.open) return;
        long now = NodeClock.millis();
        if (now - e.openedAt < cooldownMillis) throw new OpenException(partner, service, (cooldownMillis - (now - e.openedAt) + 999) / 1000);
        // Cooldown over: let one trial through. A trial that never reported back (a crash) does not block the breaker for ever.
        if (e.trialInFlight && now - e.trialStartedAt < cooldownMillis) throw new OpenException(partner, service, (cooldownMillis - (now - e.trialStartedAt) + 999) / 1000);
        e.trialInFlight = true;
        e.trialStartedAt = now;
    }

    /** The partner answered the call in a way that shows the service is up (success, or a refusal of the request itself). Closes the breaker. */
    public synchronized void onAnswered(String partner, String service) { entries.remove(key(partner, service)); }

    /** The call failed in a way that shows the service is unhealthy: no answer, timeout, or a server error. */
    public synchronized void onFailure(String partner, String service) {
        Entry e = entries.computeIfAbsent(key(partner, service), k -> new Entry());
        long now = NodeClock.millis();
        if (e.open) {                       // the half-open trial failed: open again for a full cooldown
            e.openedAt = now; e.trialInFlight = false;
            return;
        }
        e.failures++;
        if (e.failures >= threshold) { e.open = true; e.openedAt = now; e.trialInFlight = false; }
    }

    /**
     * The call ended without showing whether the service is healthy (for example the caller's own deadline cut it short).
     * It neither counts nor closes the breaker, but a half-open trial is released so another can run.
     */
    public synchronized void onInconclusive(String partner, String service) {
        Entry e = entries.get(key(partner, service));
        if (e != null && e.open) e.trialInFlight = false;
    }

    /** Closes a breaker by hand (an administrator knows the service is back). */
    public synchronized void reset(String partner, String service) { entries.remove(key(partner, service)); }

    /** Every breaker that has recorded a failure, for the console. */
    public synchronized List<Snapshot> snapshot() {
        long now = NodeClock.millis();
        List<Snapshot> out = new ArrayList<>();
        for (Map.Entry<String, Entry> m : entries.entrySet()) {
            String[] k = m.getKey().split("\u0000", 2);
            Entry e = m.getValue();
            State s = !e.open ? State.CLOSED : (now - e.openedAt >= cooldownMillis ? State.HALF_OPEN : State.OPEN);
            out.add(new Snapshot(k[0], k[1], s, e.failures, e.open ? e.openedAt : 0L, e.open ? e.openedAt + cooldownMillis : 0L));
        }
        out.sort(Comparator.comparing((Snapshot x) -> x.partner).thenComparing(x -> x.service));
        return out;
    }
}
