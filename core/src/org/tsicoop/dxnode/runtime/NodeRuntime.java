package org.tsicoop.dxnode.runtime;

import org.tsicoop.dxnode.profile.ContractStore;
import org.tsicoop.dxnode.profile.ProfileReconciler;
import org.tsicoop.dxnode.profile.ProfileSet;
import org.tsicoop.dxnode.registry.RegistryClient;
import org.tsicoop.dxnode.registry.RegistryException;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.registry.RegistrySnapshot;

/**
 * The running node's view of the registry and the profile. {@link #tick()} refreshes the registry when it is
 * due and, whenever a new snapshot has been accepted, reconciles contracts and partners to it. The node's own
 * entry must exist in the snapshot and carry the role the node was initialised with; otherwise nothing is
 * reconciled and calls stay refused.
 */
public final class NodeRuntime {

    private final RegistryClient client;
    private final ProfileSet profiles;
    private final String localNodeId;
    private final String configuredRole;
    private long reconciledSeq = -1;
    private volatile String lastProblem;

    public NodeRuntime(RegistryClient client, ProfileSet profiles, String localNodeId, String configuredRole) {
        this.client = client; this.profiles = profiles; this.localNodeId = localNodeId; this.configuredRole = configuredRole;
    }

    public RegistryClient client() { return client; }
    public String localNodeId() { return localNodeId; }
    public String role() { return configuredRole; }

    /** The last reason the node could not reconcile, or null. Shown in the console and the audit stream (C12). */
    public String lastProblem() { return lastProblem; }

    /** Fetches the registry now (an administrator asked), then reconciles if a newer snapshot was accepted. Never throws. */
    public synchronized void refreshNow() {
        client.refresh();
        try {
            RegistrySnapshot s = client.snapshot();
            if (s.seq != reconciledSeq) reconcile(s);
        } catch (RegistryException e) {
            lastProblem = e.getMessage();
        } catch (Exception e) {
            lastProblem = "Reconcile failed: " + e.getMessage();
        }
    }

    /** What the console shows: the node's own role, the snapshot held, the last problem and the last refresh attempts. */
    public synchronized java.util.Map<String, Object> status() {
        java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("node_id", localNodeId);
        m.put("node_role", configuredRole);
        m.put("mode", client.mode() == RegistryClient.Mode.TEST ? "test" : "production");   // the console shows a banner in test mode
        try {
            RegistrySnapshot s = client.snapshot();
            m.put("snapshot_state", "valid");
            m.put("seq", s.seq);
            m.put("environment", s.environment);
            m.put("issued_at", s.issuedAt.toString());
            m.put("valid_until", s.validUntil.toString());
            m.put("node_count", s.nodes().size());
        } catch (RegistryException e) {
            m.put("snapshot_state", e.code());          // not loaded, or expired: calls are refused
        }
        m.put("problem", lastProblem);
        java.util.List<java.util.Map<String, Object>> recent = new java.util.ArrayList<>();
        java.util.List<RegistryClient.RefreshEvent> ev = client.events();
        for (int i = Math.max(0, ev.size() - 10); i < ev.size(); i++) {
            java.util.Map<String, Object> e = new java.util.LinkedHashMap<>();
            e.put("at", ev.get(i).at.toString()); e.put("accepted", ev.get(i).accepted);
            e.put("reason", ev.get(i).reason); e.put("detail", ev.get(i).detail);
            recent.add(e);
        }
        m.put("recent_refreshes", recent);
        return m;
    }

    /** Refreshes if due, and reconciles when the held snapshot is newer than the last one reconciled. Never throws. */
    public synchronized void tick() {
        try {
            if (client.refreshDue()) client.refresh();
            RegistrySnapshot s = client.snapshot();
            if (s.seq != reconciledSeq) reconcile(s);
        } catch (RegistryException e) {
            lastProblem = e.getMessage();           // not loaded or expired: calls fail closed, nothing to reconcile
        } catch (Exception e) {
            lastProblem = "Reconcile failed: " + e.getMessage();
        }
    }

    private void reconcile(RegistrySnapshot s) throws Exception {
        RegistryNode me = s.node(localNodeId);
        if (me == null) throw new IllegalStateException("This node (" + localNodeId + ") is not in the registry.");
        if (!me.roles.contains(configuredRole)) {
            throw new IllegalStateException("This node is initialised as " + configuredRole + " but the registry lists it as " + me.roleNames() + ".");
        }
        if (client.mode() == RegistryClient.Mode.PRODUCTION && org.tsicoop.dxnode.framework.PeerTls.isQuickTunnel(me.fqdn)) {
            throw new IllegalStateException("This node's registry address is a trycloudflare.com tunnel, which is refused in production.");
        }
        ContractStore.apply(ProfileReconciler.plan(me, s, profiles));
        PartnerSync.apply(s, localNodeId);
        reconciledSeq = s.seq;
        lastProblem = null;
    }
}
