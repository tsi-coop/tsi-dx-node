package org.tsicoop.dxnode.profile;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/** What should exist on this node, worked out from the registry and the profile. Pure data; {@link ContractStore} makes it so. */
public final class ReconcilePlan {

    public static final class Participant {
        public final String nodeId;
        public final boolean active;
        Participant(String nodeId, boolean active) { this.nodeId = nodeId; this.active = active; }
    }

    /** A service contract: one this node owns, or a read-only local copy of a partner's service. */
    public static final class Contract {
        public final UUID id;
        public final String profileVersion;
        public final Service service;
        public final String ownerNodeId;
        public final boolean own;
        public final List<Participant> participants = new ArrayList<>();
        Contract(UUID id, String profileVersion, Service service, String ownerNodeId, boolean own) {
            this.id = id; this.profileVersion = profileVersion; this.service = service; this.ownerNodeId = ownerNodeId; this.own = own;
        }
    }

    private final List<Contract> contracts = new ArrayList<>();

    void add(Contract c) { contracts.add(c); }

    public List<Contract> contracts() { return Collections.unmodifiableList(contracts); }

    public Set<UUID> ids() {
        Set<UUID> s = new HashSet<>();
        for (Contract c : contracts) s.add(c.id);
        return s;
    }

    public Contract get(UUID id) {
        for (Contract c : contracts) if (c.id.equals(id)) return c;
        return null;
    }
}
