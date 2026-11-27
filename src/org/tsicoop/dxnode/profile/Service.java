package org.tsicoop.dxnode.profile;

import com.fasterxml.jackson.databind.JsonNode;
import org.tsicoop.dxnode.registry.RegistryNode.Role;

/** One service a role hosts, as the profile defines it (spec 5.3). Immutable. */
public final class Service {

    public enum Lane { SYNC, ASYNC }

    public final String id;
    public final Role ownerRole;
    public final Role callerRole;
    public final Relationship relationship;
    public final Lane lane;
    public final JsonNode requestSchema;
    public final JsonNode responseSchema;     // sync only
    public final Integer timeoutMs;           // sync only
    public final JsonNode retry;              // async only, optional: {attempts, schedule_seconds}
    public final String ordering;
    public final String idempotencyKey;

    /** The built-in DPDP-ARTEFACTS service: an async envelope with an empty body, carrying signed artefacts unchanged. */
    static Service builtinArtefacts(Role ownerRole) {
        try {
            return new Service("DPDP-ARTEFACTS", ownerRole, null, Relationship.ROLE_POLICY, Lane.ASYNC,
                    new com.fasterxml.jackson.databind.ObjectMapper().readTree(org.tsicoop.dxnode.envelope.Envelope.artefactsContractSchema()),
                    null, null, null, "PER_PARTNER", "message_id");
        } catch (java.io.IOException e) { throw new IllegalStateException(e); }
    }

    Service(String id, Role ownerRole, Role callerRole, Relationship relationship, Lane lane, JsonNode requestSchema,
            JsonNode responseSchema, Integer timeoutMs, JsonNode retry, String ordering, String idempotencyKey) {
        this.id = id; this.ownerRole = ownerRole; this.callerRole = callerRole; this.relationship = relationship; this.lane = lane;
        this.requestSchema = requestSchema; this.responseSchema = responseSchema; this.timeoutMs = timeoutMs; this.retry = retry;
        this.ordering = ordering; this.idempotencyKey = idempotencyKey;
    }
}
