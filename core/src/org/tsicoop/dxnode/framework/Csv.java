package org.tsicoop.dxnode.framework;

import java.util.ArrayList;
import java.util.List;

/**
 * CSV as RFC 4180 defines it, read strictly. The anonymisation rules are applied by column, so a row whose columns
 * cannot be told apart for certain is refused: a guess could send a personal value in the clear. Error messages name
 * the row, never its content.
 */
final class Csv {

    private Csv() {}

    /**
     * The header followed by the rows. Blank lines are left out.
     *
     * @throws IllegalArgumentException with a "Contract Violation" message for bad quoting, no header, or a row whose
     *         number of values differs from the header's
     */
    static List<List<String>> parse(String text) {
        List<List<String>> rows = new ArrayList<>();
        List<String> row = new ArrayList<>();
        StringBuilder value = new StringBuilder();
        boolean inQuotes = false, wasQuoted = false;
        int i = text.startsWith("\uFEFF") ? 1 : 0;   // a byte order mark would otherwise become part of the first name
        for (; i <= text.length(); i++) {
            boolean end = i == text.length();
            char c = end ? '\n' : text.charAt(i);
            if (inQuotes) {
                if (end) throw violation(rows, "a quoted value is not closed");
                if (c != '"') value.append(c);
                else if (i + 1 < text.length() && text.charAt(i + 1) == '"') { value.append('"'); i++; }
                else inQuotes = false;
            } else if (c == ',') {
                row.add(value.toString()); value.setLength(0); wasQuoted = false;
            } else if (c == '\n' || c == '\r') {
                if (c == '\r' && i + 1 < text.length() && text.charAt(i + 1) == '\n') i++;
                boolean blank = row.isEmpty() && !wasQuoted && value.toString().isBlank();
                row.add(value.toString()); value.setLength(0); wasQuoted = false;
                if (!blank) {
                    if (!rows.isEmpty() && row.size() != rows.get(0).size()) {
                        throw violation(rows, "it has " + row.size() + " values and the header has " + rows.get(0).size());
                    }
                    rows.add(row);
                }
                row = new ArrayList<>();
            } else if (wasQuoted) {
                throw violation(rows, "text follows a closing quote");
            } else if (c == '"') {
                if (value.length() > 0) throw violation(rows, "a quote appears inside an unquoted value");
                inQuotes = true; wasQuoted = true;
            } else {
                value.append(c);
            }
        }
        if (rows.isEmpty()) throw new IllegalArgumentException("Contract Violation: empty CSV payload.");
        return rows;
    }

    /** One line, without its line ending, quoting each value that needs it. */
    static String line(List<String> values) {
        if (values.size() == 1 && values.get(0).isBlank()) return "\"" + values.get(0) + "\"";   // else read back as a blank line
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < values.size(); i++) {
            String v = values.get(i);
            if (i > 0) out.append(',');
            boolean quote = v.indexOf(',') >= 0 || v.indexOf('"') >= 0 || v.indexOf('\n') >= 0 || v.indexOf('\r') >= 0
                    || (i == 0 && v.startsWith("\uFEFF"));
            out.append(quote ? "\"" + v.replace("\"", "\"\"") + "\"" : v);
        }
        return out.toString();
    }

    private static IllegalArgumentException violation(List<List<String>> before, String problem) {
        String where = before.isEmpty() ? "the CSV header" : "CSV row " + before.size();
        return new IllegalArgumentException("Contract Violation: " + where + " is refused: " + problem + ".");
    }
}
