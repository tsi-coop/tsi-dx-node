package org.tsicoop.dxnode.framework;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;

import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;

/**
 * Where a contract's {@code pii_anonymization} rules reach. A rule names a field, and applies to every field of that name
 * in the record, at any depth, inside objects and lists. It errs towards anonymising more, never less.
 */
final class Anonymisation {

    private Anonymisation() {}

    /** Schema keywords whose values are data, not schemas. */
    private static final Set<String> DATA_KEYWORDS = Set.of("const", "enum", "default", "examples");

    static boolean applies(Object rule) { return rule != null && !"NONE".equalsIgnoreCase(rule.toString()); }

    /** Replaces the value of every field a rule names, in place, with {@code transform(value, rule)}. */
    @SuppressWarnings("unchecked")
    static void apply(Object node, JSONObject rules, BiFunction<Object, String, Object> transform) {
        if (node instanceof JSONArray) {
            for (Object item : (JSONArray) node) apply(item, rules, transform);
        } else if (node instanceof JSONObject) {
            for (Map.Entry<Object, Object> e : ((Map<Object, Object>) node).entrySet()) {
                Object rule = rules.get(e.getKey());
                if (applies(rule)) e.setValue(transform.apply(e.getValue(), rule.toString()));
                else apply(e.getValue(), rules, transform);
            }
        }
    }

    interface Check { void field(String path, Object value, Object rule); }

    /** Visits every field a rule names, with its path, for example {@code guarantors[1].phone}. */
    static void visit(Object node, JSONObject rules, String path, Check check) {
        if (node instanceof JSONArray) {
            JSONArray items = (JSONArray) node;
            for (int i = 0; i < items.size(); i++) visit(items.get(i), rules, path + "[" + i + "]", check);
        } else if (node instanceof JSONObject) {
            for (Object key : ((JSONObject) node).keySet()) {
                String at = path.isEmpty() ? key.toString() : path + "." + key;
                Object value = ((JSONObject) node).get(key), rule = rules.get(key);
                if (applies(rule)) check.field(at, value, rule);
                else visit(value, rules, at, check);
            }
        }
    }

    /**
     * Lifts the value rules of every field a rule names, wherever the schema declares it: an anonymised value is a mask,
     * hash or token and no longer has the original's type or pattern. Changes the schema passed in.
     */
    @SuppressWarnings("unchecked")
    static void relaxSchema(Object schema, JSONObject rules) {
        if (schema instanceof JSONArray) {
            for (Object item : (JSONArray) schema) relaxSchema(item, rules);
        } else if (schema instanceof JSONObject) {
            for (Map.Entry<Object, Object> e : ((Map<Object, Object>) schema).entrySet()) {
                if ("properties".equals(e.getKey())) relaxProperties(e.getValue(), rules);
                else if (!DATA_KEYWORDS.contains(e.getKey())) relaxSchema(e.getValue(), rules);
            }
        }
    }

    /** The same for the value of a schema's {@code properties} keyword. */
    @SuppressWarnings("unchecked")
    static void relaxProperties(Object properties, JSONObject rules) {
        if (!(properties instanceof JSONObject)) return;
        for (Map.Entry<Object, Object> p : ((Map<Object, Object>) properties).entrySet()) {
            if (rules.containsKey(p.getKey())) p.setValue(new JSONObject());
            else relaxSchema(p.getValue(), rules);
        }
    }
}
