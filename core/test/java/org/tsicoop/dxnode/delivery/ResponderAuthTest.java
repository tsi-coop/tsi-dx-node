package org.tsicoop.dxnode.delivery;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class ResponderAuthTest {
    private static final byte[] BODY = "{\"customer_id\":\"x\"}".getBytes(StandardCharsets.UTF_8);
    private static final String C1 = "11111111-1111-1111-1111-111111111111", C2 = "22222222-2222-2222-2222-222222222222";
    private static final long NOW = 1_800_000_000_000L;

    @Test void secretsAreRandomAndLongEnough() {
        String a = ResponderAuth.newSecret(), b = ResponderAuth.newSecret();
        assertEquals(64, a.length());
        assertNotEquals(a, b);
    }

    @Test void aSignedCallVerifies() {
        String s = ResponderAuth.newSecret();
        String sig = ResponderAuth.sign(s, C1, NOW, BODY);
        assertTrue(sig.startsWith("v1="));
        assertTrue(ResponderAuth.verify(s, C1, Long.toString(NOW), sig, BODY, NOW + 1000));
    }

    @Test void wrongSecretBodyOrContractIsRefused() {
        String s = ResponderAuth.newSecret();
        String sig = ResponderAuth.sign(s, C1, NOW, BODY);
        assertFalse(ResponderAuth.verify(ResponderAuth.newSecret(), C1, Long.toString(NOW), sig, BODY, NOW));
        assertFalse(ResponderAuth.verify(s, C1, Long.toString(NOW), sig, "{}".getBytes(StandardCharsets.UTF_8), NOW));
        assertFalse(ResponderAuth.verify(s, C2, Long.toString(NOW), sig, BODY, NOW), "a captured call must not work for another contract");
        assertFalse(ResponderAuth.verify(s, C1, Long.toString(NOW + 1), sig, BODY, NOW), "the timestamp is signed");
    }

    @Test void staleOrFutureCallsAreRefused() {
        String s = ResponderAuth.newSecret();
        String sig = ResponderAuth.sign(s, C1, NOW, BODY);
        assertTrue(ResponderAuth.verify(s, C1, Long.toString(NOW), sig, BODY, NOW + ResponderAuth.MAX_SKEW_MS));
        assertFalse(ResponderAuth.verify(s, C1, Long.toString(NOW), sig, BODY, NOW + ResponderAuth.MAX_SKEW_MS + 1));
        assertFalse(ResponderAuth.verify(s, C1, Long.toString(NOW), sig, BODY, NOW - ResponderAuth.MAX_SKEW_MS - 1));
    }

    @Test void missingOrMalformedHeadersAreRefused() {
        String s = ResponderAuth.newSecret();
        String sig = ResponderAuth.sign(s, C1, NOW, BODY);
        assertFalse(ResponderAuth.verify(s, C1, null, sig, BODY, NOW));
        assertFalse(ResponderAuth.verify(s, C1, Long.toString(NOW), null, BODY, NOW));
        assertFalse(ResponderAuth.verify(s, C1, "abc", sig, BODY, NOW));
        assertFalse(ResponderAuth.verify(null, C1, Long.toString(NOW), sig, BODY, NOW));
    }

    /** The same vector is computed by test/mock_responder.py, so the two implementations stay in step. */
    @Test void signatureMatchesTheDocumentedFormula() {
        assertEquals("v1=9268cda5bd694e02833ba38c0f16409bb873771020b9194e9d0633e112f74534",
                ResponderAuth.sign("k", "c", 1L, "b".getBytes(StandardCharsets.UTF_8)));
    }
}
