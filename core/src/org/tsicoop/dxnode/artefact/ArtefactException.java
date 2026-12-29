package org.tsicoop.dxnode.artefact;

import org.tsicoop.dxnode.protocol.Reason;
import org.tsicoop.dxnode.protocol.Protocol;
/** A refusal in the artefact layer, carrying the protocol's error code (spec 5.4). */
public class ArtefactException extends Exception {

    private final String code;

    public ArtefactException(String code, String message) {
        super(code + ": " + message);
        this.code = code;
    }

    public ArtefactException(Reason reason, String message) { this(Protocol.code(reason), message); }

    public String code() { return code; }
}
