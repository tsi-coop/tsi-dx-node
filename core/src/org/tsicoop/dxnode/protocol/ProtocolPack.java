package org.tsicoop.dxnode.protocol;

import org.json.simple.JSONObject;
import org.tsicoop.dxnode.profile.Service;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.registry.RegistryNode.Role;
import org.tsicoop.dxnode.role.RoleException;

import java.util.List;

/**
 * What a protocol adds to the node. core asks; the pack answers. A pack cannot switch off a core signature, registry or
 * replay check (NODE-010): nothing here is consulted by those checks.
 *
 * Roles and relationship rules are still core types (RegistryNode.Role, profile.Relationship); they move behind this
 * interface with the registry split.
 */
public interface ProtocolPack {

    /** The protocol's id, for example {@code "dpdp"}. */
    String id();

    // --- who may call whom ----------------------------------------------------------------------

    void requireMayCall(RegistryNode caller, RegistryNode callee, boolean liveShare) throws RoleException;

    // --- data contracts -------------------------------------------------------------------------

    /** Whether this node, in its role, may author a data contract. */
    void checkDataContractCreate(Role local) throws RoleException;

    /** Whether this node, in its role, may host or accept an invitation to a data contract. */
    void checkDataContractAccept(Role local) throws RoleException;

    /** Whether this registry entry may be invited to a data contract. */
    void checkDataContractInvitee(RegistryNode invitee) throws RoleException;

    // --- messages -------------------------------------------------------------------------------

    /** The protocol's shape rules, both directions, before the contract's own schema.
     *  @throws IllegalArgumentException with a "Contract Violation" message */
    void checkMessage(byte[] data, String format, JSONObject metadata);

    /** @param requestCorrelationId the request's correlation_id, or null */
    void checkReply(JSONObject reply, JSONObject metadata, String requestCorrelationId) throws MessageRefused;

    /** The business record inside a parsed data message, or null when the message is the record itself. */
    JSONObject wrappedRecord(Object message);

    /** The "properties" of the wrapped record in a data contract's schema, or null when the schema does not describe it. */
    Object wrappedRecordProperties(JSONObject schema);

    // --- built-in services ----------------------------------------------------------------------

    /** The services every node of this protocol hosts in the given role, without a profile. */
    List<Service> builtInServices(Role owner);
}
