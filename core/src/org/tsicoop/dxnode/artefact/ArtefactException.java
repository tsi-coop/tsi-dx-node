package org.tsicoop.dxnode.artefact;

/** A refusal in the artefact layer, carrying the standard protocol error code (spec 5.4). */
public class ArtefactException extends Exception {

    public static final String INVALID_JWS_SIGNATURE = "ERR_INVALID_JWS_SIGNATURE";
    public static final String ARTEFACT_EXPIRED = "ERR_ARTEFACT_EXPIRED";
    public static final String REPLAY_DETECTED = "ERR_REPLAY_DETECTED";
    public static final String INVALID_REQUEST = "ERR_INVALID_REQUEST";

    private final String code;

    public ArtefactException(String code, String message) {
        super(code + ": " + message);
        this.code = code;
    }

    public String code() { return code; }
}
