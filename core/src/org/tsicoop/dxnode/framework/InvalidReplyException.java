package org.tsicoop.dxnode.framework;

import org.tsicoop.dxnode.protocol.Reason;
import org.tsicoop.dxnode.protocol.Protocol;
/**
 * A sync reply that does not match the response schema its contract declares (C7). The message starts with the
 * protocol's code for a bad reply. The client API reports it as 502, a bad answer from the other side.
 */
public class InvalidReplyException extends Exception {

    public InvalidReplyException(String detail) { super(Protocol.code(Reason.BAD_REPLY) + ": " + detail); }
}
