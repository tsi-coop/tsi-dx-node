package org.tsicoop.dxnode.protocol;

import com.fasterxml.jackson.databind.JsonNode;
import org.json.simple.JSONObject;
import org.tsicoop.dxnode.profile.ProfileException;
import org.tsicoop.dxnode.profile.RelationshipRule;
import org.tsicoop.dxnode.registry.RegistryException;
import org.tsicoop.dxnode.profile.Service;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.role.RoleException;

import java.util.List;
import java.util.Set;

/**
 * What a protocol adds to the node. core asks; the pack answers. A pack cannot switch off a core signature, registry or
 * replay check (NODE-010): nothing here is consulted by those checks.
 */
public interface ProtocolPack {

    /** The protocol's id, for example {@code "dpdp"}. */
    String id();

    /** The wire versions this pack contains, the default first (NODE-025). */
    List<String> versions();

    // --- who may call whom ----------------------------------------------------------------------

    void requireMayCall(RegistryNode caller, RegistryNode callee, boolean liveShare) throws RoleException;

    // --- data contracts -------------------------------------------------------------------------

    /** Whether this node, in its role, may author a data contract. */
    void checkDataContractCreate(String localRole) throws RoleException;

    /** Whether this node, in its role, may host or accept an invitation to a data contract. */
    void checkDataContractAccept(String localRole) throws RoleException;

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
    List<Service> builtInServices(String ownerRole);

    // --- error codes ------------------------------------------------------------------------------

    /** The code the node reports for one of its own refusals. */
    String errorCode(Reason reason);

    /** The code to put on the wire for a code the node holds, or null when it has none. */
    String standardCode(String code);

    // --- roles and relationship rules -----------------------------------------------------------

    /** The protocol's role names, in a fixed order. */
    List<String> roles();

    /** A role given at initialisation or held in the database. A pack with one role may accept a missing value.
     *  @throws IllegalArgumentException when it is not one of the roles */
    String parseRole(String value);

    /** The words the console shows for a role. */
    String roleLabel(String role);

    /** Why a node in this role has no data contracts, for the console, or null when it may have them. */
    default String noDataContractsNote(String role) { return null; }

    /** The rule a profile names by this text. */
    RelationshipRule relationship(String text) throws ProfileException;

    // --- registry (NODE-031) --------------------------------------------------------------------
    // core has already checked the signature when these are asked, and checks the common fields itself.

    /** The JWS "typ" of this protocol's snapshots. */
    String registryType();

    /** The node fields this protocol adds. Any field neither here nor common refuses the snapshot. */
    Set<String> registryNodeFields();

    /** The top-level lists this protocol adds beside "nodes". Each must be present. */
    List<String> registryLists();

    /** The roles one entry lists, at least one. */
    Set<String> registryRoles(JsonNode node) throws RegistryException;

    /** The rules one entry's own fields must meet. */
    void checkRegistryNode(RegistryNode node, JsonNode raw) throws RegistryException;

    /** The rules across entries, after node ids are known to be unique. */
    void checkRegistryNodes(List<RegistryNode> nodes, JsonNode payload) throws RegistryException;
}
