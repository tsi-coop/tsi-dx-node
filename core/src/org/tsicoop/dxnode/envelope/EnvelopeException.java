package org.tsicoop.dxnode.envelope;

/** A message that breaks the envelope or data-leg rules, with the protocol error code it maps to (spec 5.4). */
public class EnvelopeException extends Exception {

    public static final String INVALID_REQUEST = "ERR_INVALID_REQUEST";
    public static final String EXTENSION_UNSUPPORTED = "ERR_EXTENSION_UNSUPPORTED";
    public static final String BASIS_MISSING = "ERR_BASIS_MISSING";

    private final String code;

    public EnvelopeException(String code, String message) {
        super(code + ": " + message);
        this.code = code;
    }

    public String code() { return code; }
}
