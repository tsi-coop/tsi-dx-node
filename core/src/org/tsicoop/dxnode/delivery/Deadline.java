package org.tsicoop.dxnode.delivery;

import org.tsicoop.dxnode.framework.NodeClock;

/**
 * The time budget of one piece of work (C9), so that nested calls share it instead of each starting a full timeout.
 *
 * The budget travels as the milliseconds <b>remaining</b> when a node sends a call, not as a clock time, because nodes
 * do not share a clock (peers tolerate five minutes of difference). Each node turns what it receives into its own
 * absolute deadline on its own clock. A call's timeout is then the smaller of the contract's timeout and what is left,
 * so a relay that forwards after a delay, or on a timeout of its own, can never run past the original caller's budget.
 */
public final class Deadline {

    /** The longest budget accepted: the same ceiling as a sync contract's timeout. */
    public static final long MAX_BUDGET_MS = 600_000;
    /** Left out of what a node uses downstream, so its answer can still travel back inside the caller's budget. */
    public static final long RETURN_MARGIN_MS = 100;

    private final long atMillis;

    private Deadline(long atMillis) { this.atMillis = atMillis; }

    public static Deadline afterMillis(long budgetMs) { return new Deadline(NodeClock.millis() + budgetMs); }

    /**
     * @return the budget in milliseconds, or null when none was given
     * @throws IllegalArgumentException when one was given and is not a whole number from 1 to {@link #MAX_BUDGET_MS}
     */
    public static Long parseBudget(Object value) {
        if (value == null) return null;
        if (!(value instanceof Number) || ((Number) value).doubleValue() != Math.rint(((Number) value).doubleValue())) {
            throw new IllegalArgumentException("deadline_ms must be a whole number of milliseconds.");
        }
        long ms = ((Number) value).longValue();
        if (ms < 1 || ms > MAX_BUDGET_MS) throw new IllegalArgumentException("deadline_ms must be from 1 to " + MAX_BUDGET_MS + ".");
        return ms;
    }

    /** Milliseconds left; zero or negative once the deadline has passed. */
    public long remainingMillis() { return atMillis - NodeClock.millis(); }

    /** True when too little is left to make a call and get an answer back. */
    public boolean exhausted() { return remainingMillis() <= RETURN_MARGIN_MS; }

    /** The timeout to use for a call: the contract's, or what is left (less the return margin) if that is smaller. */
    public long clamp(long contractTimeoutMs) { return Math.min(contractTimeoutMs, Math.max(1, remainingMillis() - RETURN_MARGIN_MS)); }

    /** True when {@link #clamp} would give less than the contract's own timeout: the deadline, not the contract, is the limit. */
    public boolean limits(long contractTimeoutMs) { return remainingMillis() - RETURN_MARGIN_MS < contractTimeoutMs; }
}
