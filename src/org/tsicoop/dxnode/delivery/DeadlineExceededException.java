package org.tsicoop.dxnode.delivery;

/**
 * The time budget of a piece of work ran out (C9): there was nothing left to make a call with, or the call was cut short
 * by the budget rather than by the contract's own timeout. The message starts with the node code {@code ERR_DEADLINE_EXCEEDED}
 * (node-only: the standard error set has no timeout code). The client API reports it as 504.
 */
public class DeadlineExceededException extends Exception {

    public static final String CODE = "ERR_DEADLINE_EXCEEDED";

    public DeadlineExceededException(String detail) { super(CODE + ": " + detail); }
}
