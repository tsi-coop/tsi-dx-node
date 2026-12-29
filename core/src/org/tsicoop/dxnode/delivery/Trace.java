package org.tsicoop.dxnode.delivery;

import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The trace id of one piece of work (C9). It travels in the node's own request body (never in the DPDP envelope or a
 * DPDP-* header), is copied by every node onto its audit record, and is passed on by an application that makes a nested
 * call, so the same id is on every hop. It carries no meaning and no personal data: a caller-chosen token of up to
 * 64 letters, digits and {@code . _ : -}, or a UUID the node makes when the caller gave none.
 */
public final class Trace {

    private static final Pattern VALID = Pattern.compile("^[A-Za-z0-9._:-]{1,64}$");

    private Trace() {}

    public static String newId() { return UUID.randomUUID().toString(); }

    /**
     * @return the id, or null when none was given
     * @throws IllegalArgumentException when one was given and is not a valid token
     */
    public static String normalize(Object value) {
        if (value == null) return null;
        String s = value.toString();
        if (s.isEmpty()) return null;
        if (!VALID.matcher(s).matches()) throw new IllegalArgumentException("trace_id must be 1 to 64 letters, digits or . _ : - .");
        return s;
    }

    /** The caller's id when it gave one, otherwise a new one. */
    public static String orNew(Object value) {
        String t = normalize(value);
        return t != null ? t : newId();
    }
}
