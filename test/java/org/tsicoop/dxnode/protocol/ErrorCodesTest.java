package org.tsicoop.dxnode.protocol;

import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.artefact.ArtefactException;
import org.tsicoop.dxnode.envelope.EnvelopeException;
import org.tsicoop.dxnode.framework.InvalidReplyException;
import org.tsicoop.dxnode.registry.RegistryException;
import org.tsicoop.dxnode.role.RoleException;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Spec UT-PRT-08: node codes map onto the closed standard set; ERR_ROLE_NOT_PERMITTED is node-only. */
class ErrorCodesTest {

    @Test
    void standardSet_isTheTwelveCodes_andMapsToItself() {
        assertEquals(12, ErrorCodes.STANDARD.size());
        for (String c : ErrorCodes.STANDARD) assertEquals(c, ErrorCodes.standardFor(c));
    }

    @Test
    void finerNodeCodes_mapOntoTheStandardCodesTheSpecNames() {
        assertEquals("ERR_CM_NOT_REGISTERED", ErrorCodes.standardFor("ERR_UNKNOWN_CM"));
        assertEquals("ERR_CM_NOT_REGISTERED", ErrorCodes.standardFor("ERR_CM_SUSPENDED"));
        assertEquals("ERR_PROCESSOR_UNREACHABLE", ErrorCodes.standardFor("ERR_PROCESSOR_UNCONFIRMED"));
        assertEquals("ERR_INVALID_REQUEST", ErrorCodes.standardFor("ERR_SHARE_NOT_CONSENTED"));
        assertEquals("ERR_INVALID_REQUEST", ErrorCodes.standardFor("ERR_WITHDRAWAL_NOT_AUTHORISED"));
        assertEquals("ERR_INVALID_REQUEST", ErrorCodes.standardFor("ERR_INVALID_RESPONSE"), "the author's answer on replies");
    }

    @Test
    void roleNotPermitted_isPresent_butNodeOnly() {
        assertTrue(ErrorCodes.isKnown("ERR_ROLE_NOT_PERMITTED"));
        assertNull(ErrorCodes.standardFor("ERR_ROLE_NOT_PERMITTED"), "no standard form: reported as itself");
        assertFalse(ErrorCodes.isKnown("ERR_MADE_UP"));
        assertNull(ErrorCodes.standardFor("ERR_MADE_UP"));
    }

    /** Every code the node's own exception classes can carry is known, and each maps into the standard set (or is the node-only one). */
    @Test
    void everyCodeTheNodeCanEmit_isKnown_andMapsIntoTheStandardSet() {
        List<String> emitted = List.of(
                ArtefactException.INVALID_JWS_SIGNATURE, ArtefactException.ARTEFACT_EXPIRED, ArtefactException.REPLAY_DETECTED, ArtefactException.INVALID_REQUEST,
                EnvelopeException.INVALID_REQUEST, EnvelopeException.EXTENSION_UNSUPPORTED, EnvelopeException.BASIS_MISSING,
                RoleException.ROLE_NOT_PERMITTED, RoleException.SHARE_NOT_CONSENTED, RoleException.PII_IN_PAYLOAD,
                RegistryException.UNKNOWN_CM, RegistryException.CM_SUSPENDED, RegistryException.REGISTRY_EXPIRED, RegistryException.REGISTRY_UNAVAILABLE,
                InvalidReplyException.CODE, org.tsicoop.dxnode.delivery.DeadlineExceededException.CODE);
        for (String c : emitted) {
            assertTrue(ErrorCodes.isKnown(c), c + " is not in the mapping table");
            String std = ErrorCodes.standardFor(c);
            if (c.equals(ErrorCodes.ROLE_NOT_PERMITTED) || c.equals(ErrorCodes.DEADLINE_EXCEEDED)) assertNull(std);
            else assertTrue(ErrorCodes.STANDARD.contains(std), c + " -> " + std);
        }
    }

    /** The code each class reports as 'standard' agrees with the one table. */
    @Test
    void classesThatMapCodes_agreeWithTheTable() throws Exception {
        for (String c : List.of(RegistryException.UNKNOWN_CM, RegistryException.CM_SUSPENDED, RegistryException.REGISTRY_EXPIRED, RegistryException.REGISTRY_UNAVAILABLE)) {
            assertEquals(ErrorCodes.standardFor(c), new RegistryException(c, "x").standardCode(), c);
        }
        assertEquals(ErrorCodes.standardFor(InvalidReplyException.CODE), InvalidReplyException.STANDARD_CODE);
    }
}
