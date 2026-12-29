package org.tsicoop.dxnode.role;

import org.tsicoop.dxnode.protocol.ErrorCodes;
import com.fasterxml.jackson.databind.JsonNode;

import java.util.Iterator;

/**
 * Keeps personal data out of a CM (BLD-001). A CM's contract schemas must be closed, so that nothing can
 * be carried that the schema does not name, and a payload may hold only the fields its schema names.
 * The schema itself comes from the profile; whether it is the right one is the profile check, not this one.
 */
public final class NoPiiGuard {

    private NoPiiGuard() {}

    /** At contract create or receive: every object in the schema must say additionalProperties false. */
    public static void requireClosedSchema(JsonNode schema) throws RoleException {
        if (schema == null || !isClosed(schema)) {
            throw new RoleException(ErrorCodes.ROLE_NOT_PERMITTED, "A CM contract schema must be closed (additionalProperties false).");
        }
    }

    private static boolean isClosed(JsonNode s) {
        if (s == null || !s.isObject()) return true;
        boolean objectLike = "object".equals(s.path("type").asText()) || s.has("properties");
        if (objectLike && !(s.has("additionalProperties") && s.get("additionalProperties").isBoolean() && !s.get("additionalProperties").asBoolean())) {
            return false;
        }
        if (s.has("properties")) {
            for (Iterator<JsonNode> it = s.get("properties").elements(); it.hasNext(); ) if (!isClosed(it.next())) return false;
        }
        if (s.has("items") && !isClosed(s.get("items"))) return false;
        return true;
    }

    /** On receive at a CM: a field the schema does not name is refused as possible personal data. */
    public static void rejectUndeclaredFields(JsonNode body, JsonNode schema) throws RoleException {
        if (body == null || schema == null) return;
        if (body.isObject() && schema.has("properties")) {
            for (Iterator<String> it = body.fieldNames(); it.hasNext(); ) {
                String f = it.next();
                if (!schema.get("properties").has(f)) {
                    throw new RoleException(ErrorCodes.PII_IN_PAYLOAD, "Field '" + f + "' is not part of the contract schema.");
                }
                rejectUndeclaredFields(body.get(f), schema.get("properties").get(f));
            }
        } else if (body.isArray() && schema.has("items")) {
            for (JsonNode x : body) rejectUndeclaredFields(x, schema.get("items"));
        }
    }
}
