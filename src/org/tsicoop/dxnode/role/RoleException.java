package org.tsicoop.dxnode.role;

/** A role-lock refusal carrying a protocol error code. */
public class RoleException extends Exception {

    public static final String ROLE_NOT_PERMITTED = "ERR_ROLE_NOT_PERMITTED";
    public static final String SHARE_NOT_CONSENTED = "ERR_SHARE_NOT_CONSENTED";
    public static final String PII_IN_PAYLOAD = "ERR_PII_IN_PAYLOAD";

    private final String code;

    public RoleException(String code, String message) {
        super(code + ": " + message);
        this.code = code;
    }

    public String code() { return code; }
}
