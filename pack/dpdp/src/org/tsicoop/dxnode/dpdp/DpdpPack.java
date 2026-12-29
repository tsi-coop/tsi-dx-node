package org.tsicoop.dxnode.dpdp;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.json.simple.JSONObject;
import org.tsicoop.dxnode.envelope.Envelope;
import org.tsicoop.dxnode.envelope.ProtocolChecks;
import org.tsicoop.dxnode.profile.Relationship;
import org.tsicoop.dxnode.profile.Service;
import org.tsicoop.dxnode.protocol.MessageRefused;
import org.tsicoop.dxnode.protocol.ProtocolPack;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.registry.RegistryNode.Role;
import org.tsicoop.dxnode.role.ContractCreateGuard;
import org.tsicoop.dxnode.role.InvitationAcceptGuard;
import org.tsicoop.dxnode.role.RoleException;
import org.tsicoop.dxnode.role.RolePolicy;

import java.util.List;

/** The DPDP protocol: its call policy, contract guards, message shapes and built-in service. */
public final class DpdpPack implements ProtocolPack {

    @Override public String id() { return "dpdp"; }

    @Override public void requireMayCall(RegistryNode caller, RegistryNode callee, boolean liveShare) throws RoleException {
        RolePolicy.requireMayCall(caller, callee, liveShare);
    }

    @Override public void checkDataContractCreate(Role local) throws RoleException {
        ContractCreateGuard.check(local, ContractCreateGuard.Kind.DATA, false, null);
    }

    @Override public void checkDataContractAccept(Role local) throws RoleException {
        InvitationAcceptGuard.checkAccept(local, ContractCreateGuard.Kind.DATA);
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
    @Override public List<Service> builtInServices(Role owner) {
        try {
            return List.of(new Service("DPDP-ARTEFACTS", owner, null, Relationship.ROLE_POLICY, Service.Lane.ASYNC,
                    new ObjectMapper().readTree(Envelope.artefactsContractSchema()),
                    null, null, null, "PER_PARTNER", "message_id"));
        } catch (java.io.IOException e) { throw new IllegalStateException(e); }
    }
}
