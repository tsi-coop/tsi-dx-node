package org.tsicoop.dxnode.role;

import com.fasterxml.jackson.databind.JsonNode;
import org.tsicoop.dxnode.registry.RegistryNode.Role;

/**
 * Enforcement point 1: contract create. A data contract is authored by the node that receives the data,
 * and a CM never receives data. A CM may only hold service contracts that come from the profile, with closed schemas.
 */
public final class ContractCreateGuard {

    public enum Kind { DATA, SERVICE }

    private ContractCreateGuard() {}

    /**
     * @param schemaOnProfile true when the schema is one the loaded profile defines for this role's service pack
     * @param schema          the contract schema (only inspected for a CM)
     */
    public static void check(Role local, Kind kind, boolean schemaOnProfile, JsonNode schema) throws RoleException {
        if (kind == Kind.DATA) {
            if (local == Role.CM) throw new RoleException(RoleException.ROLE_NOT_PERMITTED, "A CM cannot create a data contract.");
            return;
        }
        if (!schemaOnProfile) throw new RoleException(RoleException.ROLE_NOT_PERMITTED, "Service contract schema is not on the profile.");
        if (local == Role.CM) NoPiiGuard.requireClosedSchema(schema);
    }
}
