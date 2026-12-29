package org.tsicoop.dxnode.protocol;

import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.artefact.ArtefactException;
import org.tsicoop.dxnode.envelope.EnvelopeException;
import org.tsicoop.dxnode.framework.InvalidReplyException;
import org.tsicoop.dxnode.registry.RegistryException;
import org.tsicoop.dxnode.role.RoleException;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Spec UT-PRT-08: node codes map onto the closed standard set; ERR_ROLE_NOT_PERMITTED is standard (ROL-011); ERR_SHARE_NOT_CONSENTED maps to ERR_INVALID_REQUEST (SHR-002). */
class ErrorCodesTest {

    @Test
    void standardSet_isTheThirteenCodes_andMapsToItself() {
        assertEquals(13, ErrorCodes.STANDARD.size());
        for (String c : ErrorCodes.STANDARD) assertEquals(c, ErrorCodes.standardFor(c));
    }

    @Test
    void finerNodeCodes_mapOntoTheStandardCodesTheSpecNames() {
        assertEquals("ERR_CM_NOT_REGISTERED", ErrorCodes.standardFor("ERR_UNKNOWN_CM"));
        assertEquals("ERR_CM_NOT_REGISTERED", ErrorCodes.standardFor("ERR_CM_SUSPENDED"));
        assertEquals("ERR_PROCESSOR_UNREACHABLE", ErrorCodes.standardFor("ERR_PROCESSOR_UNCONFIRMED"));
        assertEquals("ERR_INVALID_REQUEST", ErrorCodes.standardFor("ERR_WITHDRAWAL_NOT_AUTHORISED"));
        assertEquals("ERR_INVALID_REQUEST", ErrorCodes.standardFor("ERR_INVALID_RESPONSE"), "the author's answer on replies");
    }

    @Test
    void roleNotPermitted_isStandard() {
        assertEquals("ERR_ROLE_NOT_PERMITTED", ErrorCodes.standardFor("ERR_ROLE_NOT_PERMITTED"), "ROL-011");
        assertEquals("ERR_INVALID_REQUEST", ErrorCodes.standardFor("ERR_SHARE_NOT_CONSENTED"), "SHR-002 names ERR_INVALID_REQUEST");
        assertFalse(ErrorCodes.isKnown("ERR_MADE_UP"));
        assertNull(ErrorCodes.standardFor("ERR_MADE_UP"));
    }

    /** Every code the node's own exception classes can carry is known, and each maps into the standard set (or is the node-only one). */
    @Test
    void everyCodeTheNodeCanEmit_isKnown_andMapsIntoTheStandardSet() {
        List<String> emitted = List.of(
                ErrorCodes.INVALID_JWS_SIGNATURE, ErrorCodes.ARTEFACT_EXPIRED, ErrorCodes.REPLAY_DETECTED, ErrorCodes.INVALID_REQUEST,
                EnvelopeException.INVALID_REQUEST, EnvelopeException.EXTENSION_UNSUPPORTED, EnvelopeException.BASIS_MISSING,
                ErrorCodes.ROLE_NOT_PERMITTED, ErrorCodes.SHARE_NOT_CONSENTED, ErrorCodes.PII_IN_PAYLOAD,
                ErrorCodes.UNKNOWN_CM, ErrorCodes.CM_SUSPENDED, ErrorCodes.REGISTRY_EXPIRED, ErrorCodes.REGISTRY_UNAVAILABLE,
                ErrorCodes.INVALID_RESPONSE, org.tsicoop.dxnode.delivery.DeadlineExceededException.CODE);
        for (String c : emitted) {
            assertTrue(ErrorCodes.isKnown(c), c + " is not in the mapping table");
            String std = ErrorCodes.standardFor(c);
            if (c.equals(ErrorCodes.DEADLINE_EXCEEDED)) assertNull(std);
            else assertTrue(ErrorCodes.STANDARD.contains(std), c + " -> " + std);
        }
    }

    /** The code each class reports as 'standard' agrees with the one table. */
    @Test
    void classesThatMapCodes_agreeWithTheTable() throws Exception {
        for (String c : List.of(ErrorCodes.UNKNOWN_CM, ErrorCodes.CM_SUSPENDED, ErrorCodes.REGISTRY_EXPIRED, ErrorCodes.REGISTRY_UNAVAILABLE)) {
            assertEquals(ErrorCodes.standardFor(c), new RegistryException(c, "x").standardCode(), c);
        }
        assertEquals("ERR_INVALID_REQUEST", ErrorCodes.standardFor(Protocol.code(Reason.BAD_REPLY)));
        for (Reason r : Reason.values()) assertTrue(ErrorCodes.isKnown(Protocol.code(r)), r + " has no known code");
    }
}
