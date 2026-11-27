package org.tsicoop.dxnode.artefact;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** UT-ART-01: RFC 8785 examples. The full shared vector set is run by the conformance team after hand-back. */
class JcsTest {

    private static String num(long bits) throws Exception {
        return Jcs.number(Double.longBitsToDouble(bits));
    }

    /** RFC 8785 Appendix B number serialisation table. */
    @Test
    void jcs_numbers_matchRfc8785AppendixB() throws Exception {
        assertEquals("0", num(0x0000000000000000L));
        assertEquals("0", num(0x8000000000000000L));
        assertEquals("5e-324", num(0x0000000000000001L));
        assertEquals("-5e-324", num(0x8000000000000001L));
        assertEquals("1.7976931348623157e+308", num(0x7fefffffffffffffL));
        assertEquals("-1.7976931348623157e+308", num(0xffefffffffffffffL));
        assertEquals("9007199254740992", num(0x4340000000000000L));
        assertEquals("-9007199254740992", num(0xc340000000000000L));
        assertEquals("295147905179352830000", num(0x4430000000000000L));
        assertEquals("9.999999999999997e+22", num(0x44b52d02c7e14af5L));
        assertEquals("1e+23", num(0x44b52d02c7e14af6L));
        assertEquals("1.0000000000000001e+23", num(0x44b52d02c7e14af7L));
        assertEquals("999999999999999700000", num(0x444b1ae4d6e2ef4eL));
        assertEquals("999999999999999900000", num(0x444b1ae4d6e2ef4fL));
        assertEquals("1e+21", num(0x444b1ae4d6e2ef50L));
        assertEquals("9.999999999999997e-7", num(0x3eb0c6f7a0b5ed8cL));
        assertEquals("0.000001", num(0x3eb0c6f7a0b5ed8dL));
        assertEquals("333333333.3333332", num(0x41b3de4355555553L));
        assertEquals("333333333.33333325", num(0x41b3de4355555554L));
        assertEquals("333333333.3333333", num(0x41b3de4355555555L));
        assertEquals("333333333.3333334", num(0x41b3de4355555556L));
        assertEquals("333333333.33333343", num(0x41b3de4355555557L));
        assertEquals("-0.0000033333333333333333", num(0xbecbf647612f3696L));
    }

    @Test
    void jcs_nanAndInfinity_areRefused() {
        assertThrows(ArtefactException.class, () -> Jcs.number(Double.NaN));
        assertThrows(ArtefactException.class, () -> Jcs.number(Double.POSITIVE_INFINITY));
    }

    /** RFC 8785 section 3.2.2: numbers, string escaping and literals together. */
    @Test
    void jcs_rfcExample_numbersStringsLiterals() throws Exception {
        String in = "{\"numbers\":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"
                  + "\"string\":\"\\u20ac$\\u000F\\u000aA'\\u0042\\u0022\\u005c\\\\\\\"\\/\","
                  + "\"literals\":[null,true,false]}";
        String out = "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],"
                   + "\"string\":\"\u20ac$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}";
        assertEquals(out, Jcs.canonicalize(in));
    }

    /** RFC 8785 section 3.2.3: members sort by UTF-16 code units, not by code point. */
    @Test
    void jcs_keysSortByUtf16CodeUnits() throws Exception {
        String in = "{\"\\u20ac\":\"Euro Sign\",\"\\r\":\"Carriage Return\",\"\\ufb33\":\"Hebrew\","
                  + "\"1\":\"One\",\"\\ud83d\\ude00\":\"Smiley\",\"\\u0080\":\"Control\",\"\\u00f6\":\"O Diaeresis\"}";
        String out = Jcs.canonicalize(in);
        int[] order = {out.indexOf("Carriage Return"), out.indexOf("One"), out.indexOf("Control"),
                       out.indexOf("O Diaeresis"), out.indexOf("Euro Sign"), out.indexOf("Smiley"), out.indexOf("Hebrew")};
        for (int i = 1; i < order.length; i++) {
            if (order[i - 1] >= order[i]) throw new AssertionError("key order wrong at position " + i + ": " + out);
        }
    }

    @Test
    void jcs_duplicateMemberNames_areRefused() {
        assertThrows(ArtefactException.class, () -> Jcs.canonicalize("{\"a\":1,\"a\":2}"));
    }

    @Test
    void jcs_sameValueDifferentLayout_givesSameBytes() throws Exception {
        assertEquals(Jcs.canonicalize("{\"b\":1,\"a\":[1, 2 ,3]}"), Jcs.canonicalize("{ \"a\" : [1,2,3],\n \"b\" : 1.0 }"));
    }
}
