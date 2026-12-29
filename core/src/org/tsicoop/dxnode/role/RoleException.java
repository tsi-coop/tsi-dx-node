package org.tsicoop.dxnode.role;

import org.tsicoop.dxnode.protocol.Reason;
import org.tsicoop.dxnode.protocol.Protocol;
/** A role-lock refusal carrying a protocol error code. */
public class RoleException extends Exception {

    private final String code;

    public RoleException(String code, String message) {
        super(code + ": " + message);
        this.code = code;
    }

    public RoleException(Reason reason, String message) { this(Protocol.code(reason), message); }

    public String code() { return code; }
}
