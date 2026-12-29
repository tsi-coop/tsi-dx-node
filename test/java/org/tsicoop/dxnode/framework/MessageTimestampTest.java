package org.tsicoop.dxnode.framework;

import org.junit.jupiter.api.Test;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.TimeZone;

import static org.junit.jupiter.api.Assertions.*;

/** A transfer's timestamp carries its zone, so two nodes in different zones agree on the moment. */
class MessageTimestampTest {

    private static final Instant SENT = Instant.parse("2026-12-29T06:30:00.123Z");

    @Test
    void rfc3339MeansTheSameMomentInEveryZone() {
        TimeZone before = TimeZone.getDefault();
        try {
            for (String zone : new String[]{"UTC", "Asia/Kolkata", "America/New_York"}) {
                TimeZone.setDefault(TimeZone.getTimeZone(zone));
                assertEquals(SENT, TransferEngine.parseMessageTimestamp("2026-12-29T06:30:00.123Z").toInstant(), zone);
                assertEquals(SENT, TransferEngine.parseMessageTimestamp("2026-12-29T12:00:00.123+05:30").toInstant(), zone);
            }
        } finally {
            TimeZone.setDefault(before);
        }
    }

    @Test
    void theV04FormIsStillReadAsLocalTime() {
        assertEquals(Timestamp.valueOf("2026-12-29 12:00:00.123"), TransferEngine.parseMessageTimestamp("2026-12-29 12:00:00.123"));
    }

    @Test
    void anythingElseIsRefused() {
        for (String bad : new String[]{null, "", "yesterday", "2026-12-29T12:00:00"}) {
            assertThrows(IllegalArgumentException.class, () -> TransferEngine.parseMessageTimestamp(bad), String.valueOf(bad));
        }
    }

    @Test
    void onlyAV04FormatRefusalAsksForTheOldForm() {
        assertTrue(TransferEngine.refusedTimestampFormat(500, "Internal Filter Error: Timestamp format must be yyyy-mm-dd hh:mm:ss[.fffffffff]"));
        assertFalse(TransferEngine.refusedTimestampFormat(403, "Protocol Violation: Timestamp drift exceeds 5-minute window."));
        assertFalse(TransferEngine.refusedTimestampFormat(200, "Timestamp format must be"));
    }
}
