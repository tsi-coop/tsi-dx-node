package org.tsicoop.dxnode.profile;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.tsicoop.dxnode.protocol.Protocol;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

/**
 * The service pack of one role at one profile version: the content of {@code profile/<version>/<role>.json}.
 *
 * <pre>
 * { "profile_version": "1", "role": "CM",
 *   "services": [ { "id": "relay.consent.decision",
 *                   "caller_roles": ["CM"], "relationship": "any registered CM",
 *                   "lane": "sync", "request_schema": {...}, "response_schema": {...}, "timeout_ms": 10000,
 *                   "ordering": "NONE", "idempotency_key": "message_id" },
 *                 { "id": "fid.erasure.directive", "lane": "async", "retry": {"attempts": 5, "schedule_seconds": [30,120]}, ... } ] }
 * </pre>
 * Unknown fields, a mismatch between file path and content, a rule that does not fit the roles, or a sync service
 * without a response schema and timeout all refuse the pack.
 */
public final class ProfilePack {

    private static final ObjectMapper M = new ObjectMapper();
    private static final Set<String> SERVICE_FIELDS = Set.of("id", "caller_roles", "relationship", "lane", "request_schema",
            "response_schema", "timeout_ms", "retry", "ordering", "idempotency_key");
    private static final Set<String> TOP_FIELDS = Set.of("profile_version", "role", "services");

    public final String profileVersion;
    public final String role;
    private final List<Service> services;

    private ProfilePack(String version, String role, List<Service> services) {
        this.profileVersion = version; this.role = role; this.services = Collections.unmodifiableList(services);
    }

    public List<Service> services() { return services; }

    public static ProfilePack load(Path file, String expectedVersion, String expectedRole) throws ProfileException {
        try {
            return parse(new String(Files.readAllBytes(file), java.nio.charset.StandardCharsets.UTF_8), expectedVersion, expectedRole);
        } catch (IOException e) {
            throw new ProfileException("Cannot read " + file + ": " + e.getMessage());
        }
    }

    public static ProfilePack parse(String json, String expectedVersion, String expectedRole) throws ProfileException {
        JsonNode root;
        try { root = M.readTree(json); } catch (IOException e) { throw new ProfileException("Profile is not JSON: " + e.getMessage()); }
        if (root == null || !root.isObject()) throw new ProfileException("Profile must be a JSON object.");
        unknown(root, TOP_FIELDS, "profile");
        String version = text(root, "profile_version");
        String role = role(text(root, "role"));
        if (expectedVersion != null && !expectedVersion.equals(version)) throw new ProfileException("profile_version " + version + " does not match its folder " + expectedVersion + ".");
        if (expectedRole != null && !expectedRole.equals(role)) throw new ProfileException("role " + role + " does not match its file " + expectedRole + ".");
        if (!root.path("services").isArray()) throw new ProfileException("services must be an array.");

        List<Service> out = new ArrayList<>();
        Set<String> ids = new HashSet<>();
        for (JsonNode s : root.get("services")) {
            unknown(s, SERVICE_FIELDS, "service");
            String id = text(s, "id");
            if (!ids.add(id)) throw new ProfileException("Duplicate service id " + id + ".");
            RelationshipRule rel = Protocol.require().relationship(text(s, "relationship"));
            if (!rel.ownerRole().equals(role)) throw new ProfileException(id + ": rule '" + rel.text() + "' is for services owned by " + rel.ownerRole() + ", not " + role + ".");
            if (!s.path("caller_roles").isArray() || s.get("caller_roles").size() != 1 || !role(s.get("caller_roles").get(0).asText()).equals(rel.callerRole())) {
                throw new ProfileException(id + ": caller_roles must be exactly [" + rel.callerRole() + "] for rule '" + rel.text() + "'.");
            }
            Service.Lane lane;
            switch (text(s, "lane")) {
                case "sync": lane = Service.Lane.SYNC; break;
                case "async": lane = Service.Lane.ASYNC; break;
                default: throw new ProfileException(id + ": lane must be sync or async.");
            }
            if (!s.path("request_schema").isObject()) throw new ProfileException(id + ": request_schema is required.");
            JsonNode resp = s.get("response_schema");
            Integer timeout = s.has("timeout_ms") ? s.get("timeout_ms").asInt() : null;
            if (lane == Service.Lane.SYNC) {
                if (resp == null || !resp.isObject()) throw new ProfileException(id + ": a sync service needs a response_schema.");
                if (timeout == null || timeout <= 0) throw new ProfileException(id + ": a sync service needs a positive timeout_ms.");
            } else if (resp != null || timeout != null) {
                throw new ProfileException(id + ": response_schema and timeout_ms are for sync services only.");
            }
            if (!ORDERING_VALUES.contains(text(s, "ordering")))
                throw new ProfileException(id + ": ordering must be one of " + ORDERING_VALUES + ".");
            if (!IDEMPOTENCY_KEYS.contains(text(s, "idempotency_key")))
                throw new ProfileException(id + ": idempotency_key must be one of " + IDEMPOTENCY_KEYS + ".");
            JsonNode retry = s.get("retry");
            if (retry != null) {
                if (lane != Service.Lane.ASYNC) throw new ProfileException(id + ": retry is for async services only.");
                if (!retry.path("attempts").isInt() || retry.get("attempts").asInt() < 1) throw new ProfileException(id + ": retry.attempts must be a positive integer.");
                if (!retry.path("schedule_seconds").isArray()) throw new ProfileException(id + ": retry.schedule_seconds must be an array.");
                try {   // the same limits the engine enforces on a data contract's retry setting
                    org.tsicoop.dxnode.delivery.RetryPolicy.validate(new org.json.simple.parser.JSONParser().parse(retry.toString()));
                } catch (IllegalArgumentException | org.json.simple.parser.ParseException e) {
                    throw new ProfileException(id + ": " + e.getMessage());
                }
            }
            out.add(new Service(id, role, rel.callerRole(), rel, lane, s.get("request_schema"), resp, timeout, retry,
                    text(s, "ordering"), text(s, "idempotency_key")));
        }
        return new ProfilePack(version, role, out);
    }

    /** The transport does not order messages: consent events and receipts carry their own hash-chained sequence. `PER_PARTNER` returns when the node can enforce it. */
    public static final Set<String> ORDERING_VALUES = java.util.Collections.singleton("NONE");

    /** What identifies a message for duplicate suppression: the request id, the erasure request id, or the digest of the signed record it carries. */
    public static final Set<String> IDEMPOTENCY_KEYS = new java.util.LinkedHashSet<>(java.util.Arrays.asList("request_id", "erasure_request_id", "artefact_digest"));

    private static void unknown(JsonNode n, Set<String> allowed, String what) throws ProfileException {
        if (!n.isObject()) throw new ProfileException(what + " must be an object.");
        for (Iterator<String> it = n.fieldNames(); it.hasNext(); ) {
            String f = it.next();
            if (!allowed.contains(f)) throw new ProfileException("Unknown " + what + " field: " + f);
        }
    }

    private static String text(JsonNode n, String f) throws ProfileException {
        if (!n.hasNonNull(f) || !n.get(f).isTextual() || n.get(f).asText().isEmpty()) throw new ProfileException("Missing or empty field " + f + ".");
        return n.get(f).asText();
    }

    private static String role(String v) throws ProfileException {
        if (!Protocol.require().roles().contains(v)) throw new ProfileException("Unknown role " + v + ".");
        return v;
    }
}
