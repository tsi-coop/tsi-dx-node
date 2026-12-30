package org.tsicoop.dxnode.dpdp;

import org.tsicoop.dxnode.protocol.ErrorCodes;
import org.tsicoop.dxnode.protocol.Reason;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.json.simple.JSONObject;
import org.tsicoop.dxnode.envelope.Envelope;
import org.tsicoop.dxnode.envelope.ProtocolChecks;
import org.tsicoop.dxnode.profile.ProfileException;
import org.tsicoop.dxnode.profile.Relationship;
import org.tsicoop.dxnode.profile.RelationshipRule;
import org.tsicoop.dxnode.profile.Service;
import org.tsicoop.dxnode.protocol.MessageRefused;
import org.tsicoop.dxnode.protocol.ProtocolPack;
import org.tsicoop.dxnode.registry.RegistryException;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.role.Role;
import org.tsicoop.dxnode.role.ContractCreateGuard;
import org.tsicoop.dxnode.role.InvitationAcceptGuard;
import org.tsicoop.dxnode.role.NodeRoles;
import org.tsicoop.dxnode.role.RoleException;
import org.tsicoop.dxnode.role.RolePolicy;

import java.util.List;
import java.util.Set;

/** The DPDP protocol: its call policy, contract guards, message shapes and built-in service. */
public final class DpdpPack implements ProtocolPack {

    @Override public String id() { return "dpdp"; }

    /** The version of the specification's draft v0.1. */
    @Override public List<String> versions() { return List.of("1.0"); }

    @Override public String roleLabel(String role) {
        switch (Role.valueOf(role)) {
            case CM: return "CM: Consent Manager (carries consent, never data)";
            case DF: return "DF: Data Fiduciary";
            default: return "DP: Data Processor";
        }
    }

    @Override public String noDataContractsNote(String role) {
        return Role.CM.name().equals(role)
                ? "A consent manager carries consent, never data, so it has no data contracts. Its service contracts come from the profile."
                : null;
    }

    @Override public void requireMayCall(RegistryNode caller, RegistryNode callee, boolean liveShare) throws RoleException {
        RolePolicy.requireMayCall(caller, callee, liveShare);
    }

    @Override public void checkDataContractCreate(String local) throws RoleException {
        ContractCreateGuard.check(Role.valueOf(local), ContractCreateGuard.Kind.DATA, false, null);
    }

    @Override public void checkDataContractAccept(String local) throws RoleException {
        InvitationAcceptGuard.checkAccept(Role.valueOf(local), ContractCreateGuard.Kind.DATA);
    }

    @Override public void checkDataContractInvitee(RegistryNode invitee) throws RoleException {
        InvitationAcceptGuard.checkInvitee(invitee);
    }

    @Override public void checkMessage(byte[] data, String format, JSONObject metadata) {
        ProtocolChecks.check(data, format, metadata);
    }

    @Override public void checkReply(JSONObject reply, JSONObject metadata, String requestCorrelationId) throws MessageRefused {
        ProtocolChecks.checkReply(reply, metadata, requestCorrelationId);
    }

    /** A data-leg message carries dpdp_ref and the business fields under "payload" (see envelope.DataLeg). */
    @Override public JSONObject wrappedRecord(Object message) {
        if (!(message instanceof JSONObject) || !((JSONObject) message).containsKey("dpdp_ref")) return null;
        Object payload = ((JSONObject) message).get("payload");
        return payload instanceof JSONObject ? (JSONObject) payload : null;
    }

    @Override public Object wrappedRecordProperties(JSONObject schema) {
        Object top = schema.get("properties");
        if (!(top instanceof JSONObject)) return null;
        Object payloadSchema = ((JSONObject) top).get("payload");
        return payloadSchema instanceof JSONObject ? ((JSONObject) payloadSchema).get("properties") : null;
    }

    /** DPDP-ARTEFACTS: an async envelope with an empty body, carrying signed artefacts unchanged. */
    @Override public List<Service> builtInServices(String owner) {
        try {
            return List.of(new Service("DPDP-ARTEFACTS", owner, null, Relationship.ROLE_POLICY, Service.Lane.ASYNC,
                    new ObjectMapper().readTree(Envelope.artefactsContractSchema()),
                    null, null, null, "PER_PARTNER", "message_id"));
        } catch (java.io.IOException e) { throw new IllegalStateException(e); }
    }

    @Override public List<String> roles() { return List.of(Role.CM.name(), Role.DF.name(), Role.DP.name()); }

    @Override public String parseRole(String value) { return NodeRoles.parse(value).name(); }

    @Override public RelationshipRule relationship(String text) throws ProfileException { return Relationship.parse(text); }

    @Override public String registryType() { return DpdpRegistry.TYP; }

    @Override public Set<String> registryNodeFields() { return DpdpRegistry.NODE_FIELDS; }

    @Override public List<String> registryLists() { return List.of("entries"); }

    @Override public Set<String> registryRoles(JsonNode node) throws RegistryException { return DpdpRegistry.roles(node); }

    @Override public void checkRegistryNode(RegistryNode node, JsonNode raw) throws RegistryException { DpdpRegistry.checkNode(node, raw); }

    @Override public void checkRegistryNodes(List<RegistryNode> nodes, JsonNode payload) throws RegistryException {
        DpdpRegistry.checkNodes(nodes, payload);
    }

    @Override public String errorCode(Reason reason) {
        switch (reason) {
            case UNKNOWN_PEER: return ErrorCodes.UNKNOWN_CM;
            case PEER_SUSPENDED: return ErrorCodes.CM_SUSPENDED;
            case REGISTRY_EXPIRED: return ErrorCodes.REGISTRY_EXPIRED;
            case REGISTRY_UNAVAILABLE: return ErrorCodes.REGISTRY_UNAVAILABLE;
            case BAD_SIGNATURE: return ErrorCodes.INVALID_JWS_SIGNATURE;
            case EXPIRED: return ErrorCodes.ARTEFACT_EXPIRED;
            case REPLAY: return ErrorCodes.REPLAY_DETECTED;
            case BAD_REQUEST: return ErrorCodes.INVALID_REQUEST;
            case BAD_REPLY: return ErrorCodes.INVALID_RESPONSE;
            case NOT_PERMITTED: return ErrorCodes.ROLE_NOT_PERMITTED;
            default: throw new IllegalStateException("No code for " + reason);
        }
    }

    @Override public String standardCode(String code) { return ErrorCodes.standardFor(code); }
}
