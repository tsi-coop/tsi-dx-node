package org.tsicoop.dxnode.protocol;

/** A message that breaks the protocol's rules, with the protocol's error code. */
public class MessageRefused extends Exception {

    private final String code;

    public MessageRefused(String code, String message) {
        super(code + ": " + message);
        this.code = code;
    }

    public String code() { return code; }
}
