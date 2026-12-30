package org.tsicoop.dxnode.demo;

import com.fasterxml.jackson.databind.JsonNode;
import org.json.simple.JSONObject;
import org.tsicoop.dxnode.profile.ProfileException;
import org.tsicoop.dxnode.profile.RelationshipRule;
import org.tsicoop.dxnode.profile.Service;
import org.tsicoop.dxnode.protocol.ProtocolPack;
import org.tsicoop.dxnode.protocol.Reason;
import org.tsicoop.dxnode.registry.RegistryNode;

import java.util.List;
import java.util.Set;

/**
 * The demo protocol: one role, any registered and active partner may call any other, and data contracts with plain
 * JSON Schema (plan 10.1). It adds no message rules, services or registry fields. Every core signature, registry,
 * contract and replay check still applies (DEMO-010). For demonstrations with synthetic data.
 */
public final class DemoPack implements ProtocolPack {

    public static final String ROLE = "PARTNER";

    @Override public String id() { return "demo"; }

    @Override public List<String> versions() { return List.of("1.0"); }

    /** core has already required both to be listed and routable. */
    @Override public void requireMayCall(RegistryNode caller, RegistryNode callee, boolean liveShare) {}

    @Override public void checkDataContractCreate(String localRole) {}

    @Override public void checkDataContractAccept(String localRole) {}

    @Override public void checkDataContractInvitee(RegistryNode invitee) {}

    @Override public void checkMessage(byte[] data, String format, JSONObject metadata) {}

    @Override public void checkReply(JSONObject reply, JSONObject metadata, String requestCorrelationId) {}

    /** The message is the record itself. */
    @Override public JSONObject wrappedRecord(Object message) { return null; }

    @Override public Object wrappedRecordProperties(JSONObject schema) { return null; }

    @Override public List<Service> builtInServices(String ownerRole) { return List.of(); }

    @Override public String errorCode(Reason reason) {
        switch (reason) {
            case UNKNOWN_PEER: return "ERR_UNKNOWN_PEER";
            case PEER_SUSPENDED: return "ERR_PEER_SUSPENDED";
            case REGISTRY_EXPIRED: return "ERR_REGISTRY_EXPIRED";
            case REGISTRY_UNAVAILABLE: return "ERR_REGISTRY_UNAVAILABLE";
            case BAD_SIGNATURE: return "ERR_INVALID_SIGNATURE";
            case EXPIRED: return "ERR_EXPIRED";
            case REPLAY: return "ERR_REPLAY_DETECTED";
            case BAD_REQUEST: return "ERR_INVALID_REQUEST";
            case BAD_REPLY: return "ERR_INVALID_RESPONSE";
            case NOT_PERMITTED: return "ERR_NOT_PERMITTED";
            default: throw new IllegalStateException("No code for " + reason);
        }
    }

    @Override public String standardCode(String code) { return code; }

    @Override public List<String> roles() { return List.of(ROLE); }

    /** There is only one role, so none needs to be given. */
    @Override public String parseRole(String value) {
        if (value == null || value.isEmpty() || ROLE.equals(value)) return ROLE;
        throw new IllegalArgumentException("node_role must be " + ROLE + " on a demo node.");
    }

    @Override public String roleLabel(String role) { return "Partner"; }

    @Override public RelationshipRule relationship(String text) throws ProfileException {
        throw new ProfileException("The demo protocol has no service profiles.");
    }

    @Override public String registryType() { return "demo-registry+jwt"; }

    @Override public Set<String> registryNodeFields() { return Set.of(); }

    @Override public List<String> registryLists() { return List.of(); }

    @Override public Set<String> registryRoles(JsonNode node) { return Set.of(ROLE); }

    @Override public void checkRegistryNode(RegistryNode node, JsonNode raw) {}

    @Override public void checkRegistryNodes(List<RegistryNode> nodes, JsonNode payload) {}
}
