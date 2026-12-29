package org.tsicoop.dxnode.framework;

/**
 * A sync reply that does not match the response schema its contract declares (C7). The message starts with the
 * node's code {@code ERR_INVALID_RESPONSE}, which maps onto the standard {@code ERR_INVALID_REQUEST} (spec 5.4; the
 * author's final mapping table decides). The client API reports it as 502, a bad answer from the other side.
 */
public class InvalidReplyException extends Exception {

    public static final String CODE = "ERR_INVALID_RESPONSE";
    public static final String STANDARD_CODE = "ERR_INVALID_REQUEST";

    public InvalidReplyException(String detail) { super(CODE + ": " + detail); }
}
