package org.tsicoop.dxnode.dpdp;

import com.fasterxml.jackson.databind.JsonNode;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.role.Role;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** A registry entry as DPDP reads it: one role, and the fields that go with it. */
public final class DpdpNode {

    public final Role role;
    public final String cmId;                        // CM only
    public final String domain;                      // CM only
    public final String intermediaryCmId;            // DF only
    public final List<String> declaredProcessors;    // DF only, may be empty
    public final String successorCmId;

    private DpdpNode(RegistryNode n) {
        role = Role.valueOf(n.roles.iterator().next());   // a DPDP snapshot lists exactly one
        cmId = text(n, "cm_id");
        domain = text(n, "domain");
        intermediaryCmId = text(n, "intermediary_cm_id");
        successorCmId = text(n, "successor_cm_id");
        List<String> processors = new ArrayList<>();
        JsonNode declared = n.field("declared_processors");
        if (declared != null) for (JsonNode x : declared) processors.add(x.asText());
        declaredProcessors = Collections.unmodifiableList(processors);
    }

    public static DpdpNode of(RegistryNode n) { return new DpdpNode(n); }

    private static String text(RegistryNode n, String field) {
        JsonNode x = n.field(field);
        return x == null || x.isNull() ? null : x.asText();
    }
}
