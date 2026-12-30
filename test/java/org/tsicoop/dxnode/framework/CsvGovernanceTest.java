package org.tsicoop.dxnode.framework;

import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Anonymisation of CSV is by column, so columns must be read for certain. */
class CsvGovernanceTest {

    private static JSONObject json(String text) throws Exception { return (JSONObject) new JSONParser().parse(text); }

    private static String send(String csv) throws Exception {
        return new String(TransferEngine.getInstance().applyGovernance(csv.getBytes(StandardCharsets.UTF_8), "csv", schema(), meta()),
                StandardCharsets.UTF_8);
    }

    private static void receive(String csv) throws Exception {
        TransferEngine.getInstance().validateInbound(csv.getBytes(StandardCharsets.UTF_8), "csv", schema(), meta());
    }

    private static JSONObject schema() throws Exception {
        return json("{\"fields\":[{\"name\":\"name\"},{\"name\":\"mobile\"},{\"name\":\"city\"}]}");
    }

    private static JSONObject meta() throws Exception {
        return json("{\"governance_rules\":{\"pii_anonymization\":{\"mobile\":\"MASK\"}}}");
    }

    @Test
    void aCommaInsideAQuotedValueDoesNotShiftTheColumns() throws Exception {
        String sent = send("name,mobile,city\n\"Rao, A\",9876543210,Pune\n");
        assertEquals("name,mobile,city\n\"Rao, A\",****3210,Pune\n", sent);
        receive(sent);
    }

    @Test
    void quotesAndLineBreaksInsideValuesAreKept() throws Exception {
        String sent = send("\uFEFF\"name\",mobile,city\r\n\"Asha \"\"A\"\"\",\"9876543210\",\"Pune,\nWest\"\r\n\r\n");
        assertEquals("name,mobile,city\n\"Asha \"\"A\"\"\",****3210,\"Pune,\nWest\"\n", sent);
        assertEquals(List.of("Asha \"A\"", "****3210", "Pune,\nWest"), Csv.parse(sent).get(1));
        receive(sent);
    }

    @Test
    void whatCannotBeReadForCertainIsRefused_byBothEnds_withoutQuotingTheData() throws Exception {
        String head = "name,mobile,city\n";
        for (String row : new String[]{
                "Rao, A,9876543210,Pune",          // a value too many
                "Rao,9876543210",                  // one too few
                "\"Rao,9876543210,Pune",           // quote never closed
                "Ra\"o,9876543210,Pune",           // quote inside an unquoted value
                "\"Rao\" A,9876543210,Pune"}) {    // text after the closing quote
            for (boolean sending : new boolean[]{true, false}) {
                IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                        () -> { if (sending) send(head + row); else receive(head + row); }, row);
                assertTrue(e.getMessage().startsWith("Contract Violation"), e.getMessage());
                assertFalse(e.getMessage().contains("9876543210"), e.getMessage());
            }
        }
    }

    @Test
    void theReceiverRefusesAValueSentInTheClear() {
        assertThrows(IllegalArgumentException.class, () -> receive("name,mobile,city\n\"Rao, A\",9876543210,Pune\n"));
    }

    @Test
    void theHeaderMustBeTheContractFieldsInOrder() {
        assertThrows(IllegalArgumentException.class, () -> send("name,phone,city\nRao,9876543210,Pune\n"));
    }
}
