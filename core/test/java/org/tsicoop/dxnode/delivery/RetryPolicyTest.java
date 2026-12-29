package org.tsicoop.dxnode.delivery;

import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Spec UT-REL-01 and 02 (pure part): the retry policy a contract declares, and the default when it declares none. */
class RetryPolicyTest {

    private static JSONObject meta(String retry) throws Exception {
        return (JSONObject) new JSONParser().parse("{\"format\":\"json\"" + (retry == null ? "" : ",\"retry\":" + retry) + "}");
    }

    /** UT-REL-02: with nothing configured: five tries, waiting 30 s, 2 min, 8 min, 32 min, about 43 minutes in all. */
    @Test
    void default_isFiveTriesOverAbout43Minutes() throws Exception {
        for (RetryPolicy p : new RetryPolicy[]{RetryPolicy.defaults(), RetryPolicy.fromMetadata(meta(null)), RetryPolicy.fromMetadata(null)}) {
            assertEquals(5, p.maxAttempts());
            assertEquals(30, p.delayAfter(1));
            assertEquals(120, p.delayAfter(2));
            assertEquals(480, p.delayAfter(3));
            assertEquals(1920, p.delayAfter(4));
            assertEquals(2550, p.delayAfter(1) + p.delayAfter(2) + p.delayAfter(3) + p.delayAfter(4), "42.5 minutes");
        }
    }

    /** UT-REL-01: a configured number of tries and schedule are honoured. */
    @Test
    void configured_attemptsAndSchedule_areHonoured() throws Exception {
        RetryPolicy p = RetryPolicy.fromMetadata(meta("{\"attempts\":4,\"schedule_seconds\":[10,60,3600]}"));
        assertEquals(4, p.maxAttempts());
        assertEquals(10, p.delayAfter(1));
        assertEquals(60, p.delayAfter(2));
        assertEquals(3600, p.delayAfter(3));
    }

    @Test
    void aShortSchedule_repeatsItsLastValue_forHoursLongOutages() throws Exception {
        RetryPolicy p = RetryPolicy.fromMetadata(meta("{\"attempts\":12,\"schedule_seconds\":[60,3600]}"));
        assertEquals(60, p.delayAfter(1));
        assertEquals(3600, p.delayAfter(2));
        assertEquals(3600, p.delayAfter(11), "keeps waiting an hour between tries");
    }

    @Test
    void attemptsOnly_usesTheDefaultGeometricSchedule() throws Exception {
        RetryPolicy p = RetryPolicy.fromMetadata(meta("{\"attempts\":3}"));
        assertEquals(3, p.maxAttempts());
        assertEquals(30, p.delayAfter(1));
        assertEquals(120, p.delayAfter(2));
    }

    @Test
    void validate_acceptsGoodSettings_andRefusesBadOnes() throws Exception {
        RetryPolicy.validate(((JSONObject) new JSONParser().parse("{\"r\":{\"attempts\":5,\"schedule_seconds\":[30,120]}}")).get("r"));
        RetryPolicy.validate(((JSONObject) new JSONParser().parse("{\"r\":{\"attempts\":1}}")).get("r"));
        for (String bad : new String[]{"{}", "{\"attempts\":0}", "{\"attempts\":51}", "{\"attempts\":2.5}", "{\"attempts\":\"5\"}",
                "{\"attempts\":3,\"schedule_seconds\":\"30\"}", "{\"attempts\":3,\"schedule_seconds\":[0]}", "{\"attempts\":3,\"schedule_seconds\":[-5]}",
                "{\"attempts\":3,\"schedule_seconds\":[604801]}", "{\"attempts\":3,\"schedule_seconds\":[1.5]}", "{\"attempts\":3,\"extra\":1}"}) {
            Object r = ((JSONObject) new JSONParser().parse("{\"r\":" + bad + "}")).get("r");
            assertThrows(IllegalArgumentException.class, () -> RetryPolicy.validate(r), bad);
        }
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.validate("text"));
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.validate(null));
    }
}
