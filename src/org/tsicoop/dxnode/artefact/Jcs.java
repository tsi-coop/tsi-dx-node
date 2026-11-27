package org.tsicoop.dxnode.artefact;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;

/**
 * JSON Canonicalization Scheme, RFC 8785: object members sorted by UTF-16 code units, no whitespace,
 * minimal string escaping, numbers in ECMAScript form. Duplicate member names are refused.
 * Numbers are read as IEEE 754 doubles, as the RFC requires.
 */
public final class Jcs {

    private static final ObjectMapper MAPPER = new ObjectMapper().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);

    private Jcs() {}

    public static String canonicalize(String json) throws ArtefactException {
        try {
            return canonicalize(MAPPER.readTree(json));
        } catch (ArtefactException e) {
            throw e;
        } catch (Exception e) {
            throw new ArtefactException(ArtefactException.INVALID_REQUEST, "Not canonicalisable JSON: " + e.getMessage());
        }
    }

    public static byte[] canonicalBytes(JsonNode node) throws ArtefactException {
        return canonicalize(node).getBytes(StandardCharsets.UTF_8);
    }

    public static String canonicalize(JsonNode node) throws ArtefactException {
        StringBuilder sb = new StringBuilder();
        write(node, sb);
        return sb.toString();
    }

    private static void write(JsonNode n, StringBuilder sb) throws ArtefactException {
        if (n.isObject()) {
            List<String> names = new ArrayList<>();
            for (Iterator<String> it = n.fieldNames(); it.hasNext(); ) names.add(it.next());
            Collections.sort(names);   // String.compareTo orders by UTF-16 code unit, as RFC 8785 requires
            sb.append('{');
            for (int i = 0; i < names.size(); i++) {
                if (i > 0) sb.append(',');
                string(names.get(i), sb);
                sb.append(':');
                write(n.get(names.get(i)), sb);
            }
            sb.append('}');
        } else if (n.isArray()) {
            sb.append('[');
            for (int i = 0; i < n.size(); i++) {
                if (i > 0) sb.append(',');
                write(n.get(i), sb);
            }
            sb.append(']');
        } else if (n.isTextual()) {
            string(n.textValue(), sb);
        } else if (n.isNumber()) {
            sb.append(number(n.doubleValue()));
        } else if (n.isBoolean()) {
            sb.append(n.booleanValue());
        } else if (n.isNull()) {
            sb.append("null");
        } else {
            throw new ArtefactException(ArtefactException.INVALID_REQUEST, "Unsupported JSON node type.");
        }
    }

    private static void string(String s, StringBuilder sb) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\t': sb.append("\\t"); break;
                case '\n': sb.append("\\n"); break;
                case '\f': sb.append("\\f"); break;
                case '\r': sb.append("\\r"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        sb.append('"');
    }

    /** ECMAScript Number.prototype.toString for a finite double (RFC 8785 section 3.2.2.3). */
    static String number(double d) throws ArtefactException {
        if (Double.isNaN(d) || Double.isInfinite(d)) {
            throw new ArtefactException(ArtefactException.INVALID_REQUEST, "NaN and Infinity cannot be canonicalised.");
        }
        if (d == 0) return "0";                      // includes negative zero
        String sign = d < 0 ? "-" : "";
        double abs = Math.abs(d);

        // Shortest digit string that reads back as the same double: the nearest p-digit decimal, smallest p.
        BigDecimal exact = new BigDecimal(abs);
        BigDecimal r = exact;
        for (int p = 1; p <= 17; p++) {
            BigDecimal c = exact.round(new MathContext(p, RoundingMode.HALF_EVEN));
            if (c.doubleValue() == abs) { r = c; break; }
        }
        r = r.stripTrailingZeros();
        String digits = r.unscaledValue().toString();
        int k = digits.length();
        int n = k - r.scale();                        // value = 0.digits x 10^n

        StringBuilder out = new StringBuilder(sign);
        if (k <= n && n <= 21) {
            out.append(digits);
            for (int i = 0; i < n - k; i++) out.append('0');
        } else if (0 < n && n <= 21) {
            out.append(digits, 0, n).append('.').append(digits, n, k);
        } else if (-6 < n && n <= 0) {
            out.append("0.");
            for (int i = 0; i < -n; i++) out.append('0');
            out.append(digits);
        } else {
            int e = n - 1;
            out.append(digits.charAt(0));
            if (k > 1) out.append('.').append(digits, 1, k);
            out.append('e').append(e < 0 ? '-' : '+').append(Math.abs(e));
        }
        return out.toString();
    }
}
