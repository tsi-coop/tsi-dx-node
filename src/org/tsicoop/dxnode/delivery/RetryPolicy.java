package org.tsicoop.dxnode.delivery;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;

/**
 * How an async contract's transfers are retried (C6). Read from the contract's {@code metadata.retry}:
 * <pre>{ "attempts": 5, "schedule_seconds": [30, 120, 480, 1920] }</pre>
 * {@code attempts} is the total number of tries, the first one included. {@code schedule_seconds} are the waits after
 * try 1, try 2 and so on; if the list is shorter than needed the last value repeats. With no configuration the
 * behaviour is what 0.3 did and what the specification's default means: five tries, waiting 30 s, 2 min, 8 min and
 * 32 min, about 43 minutes in all.
 */
public final class RetryPolicy {

    public static final int DEFAULT_ATTEMPTS = 5;
    public static final long DEFAULT_BASE_SECONDS = 30;
    public static final int MAX_ATTEMPTS = 50;
    public static final long MAX_DELAY_SECONDS = 7L * 24 * 3600;

    private final int attempts;
    private final long[] schedule;   // null: the default geometric schedule

    private RetryPolicy(int attempts, long[] schedule) { this.attempts = attempts; this.schedule = schedule; }

    public static RetryPolicy defaults() { return new RetryPolicy(DEFAULT_ATTEMPTS, null); }

    /** The contract's policy, or the default when it declares none. Assumes the config was validated when stored. */
    public static RetryPolicy fromMetadata(JSONObject metadata) {
        Object r = metadata == null ? null : metadata.get("retry");
        if (!(r instanceof JSONObject)) return defaults();
        JSONObject retry = (JSONObject) r;
        int attempts = retry.get("attempts") instanceof Number ? ((Number) retry.get("attempts")).intValue() : DEFAULT_ATTEMPTS;
        long[] schedule = null;
        if (retry.get("schedule_seconds") instanceof JSONArray && !((JSONArray) retry.get("schedule_seconds")).isEmpty()) {
            JSONArray a = (JSONArray) retry.get("schedule_seconds");
            schedule = new long[a.size()];
            for (int i = 0; i < schedule.length; i++) schedule[i] = ((Number) a.get(i)).longValue();
        }
        return new RetryPolicy(attempts, schedule);
    }

    /** Refuses a retry setting that cannot be honoured. @throws IllegalArgumentException with a message for the administrator */
    public static void validate(Object retry) {
        if (!(retry instanceof JSONObject)) throw new IllegalArgumentException("metadata.retry must be an object.");
        JSONObject r = (JSONObject) retry;
        for (Object k : r.keySet()) {
            if (!"attempts".equals(k) && !"schedule_seconds".equals(k)) throw new IllegalArgumentException("metadata.retry has an unknown field: " + k);
        }
        Object a = r.get("attempts");
        if (!(a instanceof Number) || ((Number) a).doubleValue() != Math.rint(((Number) a).doubleValue())
                || ((Number) a).intValue() < 1 || ((Number) a).intValue() > MAX_ATTEMPTS) {
            throw new IllegalArgumentException("metadata.retry.attempts must be a whole number from 1 to " + MAX_ATTEMPTS + ".");
        }
        Object s = r.get("schedule_seconds");
        if (s != null) {
            if (!(s instanceof JSONArray)) throw new IllegalArgumentException("metadata.retry.schedule_seconds must be an array of seconds.");
            for (Object d : (JSONArray) s) {
                if (!(d instanceof Number) || ((Number) d).doubleValue() != Math.rint(((Number) d).doubleValue())
                        || ((Number) d).longValue() < 1 || ((Number) d).longValue() > MAX_DELAY_SECONDS) {
                    throw new IllegalArgumentException("Each metadata.retry.schedule_seconds entry must be a whole number from 1 to " + MAX_DELAY_SECONDS + " (seven days).");
                }
            }
        }
    }

    /** Total tries, the first included. After this many failed tries the transfer fails for good. */
    public int maxAttempts() { return attempts; }

    /** Seconds to wait after the given number of tries has failed (1 = after the first try). */
    public long delayAfter(int triesMade) {
        int i = Math.max(1, triesMade) - 1;
        if (schedule == null) return DEFAULT_BASE_SECONDS * (long) Math.pow(4, i);
        return schedule[Math.min(i, schedule.length - 1)];
    }
}
