package org.tsicoop.dxnode.profile;

import com.fasterxml.jackson.databind.JsonNode;

/** One service a role hosts, as the profile defines it (spec 5.3). Immutable. */
public final class Service {

    public enum Lane { SYNC, ASYNC }

    public final String id;
    public final String ownerRole;
    public final String callerRole;
    public final RelationshipRule relationship;
    public final Lane lane;
    public final JsonNode requestSchema;
    public final JsonNode responseSchema;     // sync only
    public final Integer timeoutMs;           // sync only
    public final JsonNode retry;              // async only, optional: {attempts, schedule_seconds}
    public final String ordering;
    public final String idempotencyKey;

    public Service(String id, String ownerRole, String callerRole, RelationshipRule relationship, Lane lane, JsonNode requestSchema,
            JsonNode responseSchema, Integer timeoutMs, JsonNode retry, String ordering, String idempotencyKey) {
        this.id = id; this.ownerRole = ownerRole; this.callerRole = callerRole; this.relationship = relationship; this.lane = lane;
        this.requestSchema = requestSchema; this.responseSchema = responseSchema; this.timeoutMs = timeoutMs; this.retry = retry;
        this.ordering = ordering; this.idempotencyKey = idempotencyKey;
    }
}
