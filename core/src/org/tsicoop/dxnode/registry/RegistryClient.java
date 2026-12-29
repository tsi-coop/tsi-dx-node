package org.tsicoop.dxnode.registry;

import org.tsicoop.dxnode.protocol.Reason;
import org.tsicoop.dxnode.artefact.KeyResolver;
import org.tsicoop.dxnode.framework.NodeClock;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.tsicoop.dxnode.registry.RegistryException.*;

/**
 * Fetches, verifies and caches the registry snapshot and answers "may I route to this node" at call time.
 *
 * - A snapshot that fails verification is refused and the previous good one stays in use until its valid_until.
 * - Past valid_until with no good replacement, every lookup fails closed.
 * - Status is read from the cached snapshot on every call, so a SUSPENDED or REVOKED entry blocks the next
 *   call as soon as a refresh has brought it in. No restart.
 * - Only the pinned trust root is accepted as signer.
 *
 * Refresh outcomes are kept as events (in memory here; persisting them is part of the audit work, C12).
 */
public final class RegistryClient {

    public enum Mode { TEST, PRODUCTION }

    /** The mode this node runs in. */
    public Mode mode() { return mode; }

    /** One refresh attempt: accepted, or refused with a reason. */
    public static final class RefreshEvent {
        public final Instant at; public final boolean accepted; public final String reason; public final String detail;
        RefreshEvent(Instant at, boolean accepted, String reason, String detail) { this.at = at; this.accepted = accepted; this.reason = reason; this.detail = detail; }
    }

    private final SnapshotVerifier verifier;
    private final SnapshotSource source;
    private final Mode mode;
    private RegistrySnapshot held;
    private final List<RefreshEvent> events = new ArrayList<>();

    public RegistryClient(KeyResolver trustRoot, SnapshotSource source, Mode mode) {
        this.verifier = new SnapshotVerifier(trustRoot);
        this.source = source;
        this.mode = mode;
    }

    /** Tries to load a newer snapshot. Never throws; the outcome is an event and the held snapshot only changes on success. */
    public synchronized RefreshEvent refresh() {
        RefreshEvent ev;
        try {
            String compact = source.fetch();
            RegistrySnapshot s = verifier.verify(compact, held == null ? null : held.seq, mode == Mode.TEST ? "test" : "production");
            held = s;
            ev = new RefreshEvent(NodeClock.now(), true, null, "seq " + s.seq);
        } catch (RegistryException e) {
            ev = new RefreshEvent(NodeClock.now(), false, e.code(), e.getMessage());
        } catch (Exception e) {
            ev = new RefreshEvent(NodeClock.now(), false, SOURCE_UNREACHABLE, String.valueOf(e.getMessage()));
        }
        events.add(ev);
        return ev;
    }

    public synchronized List<RefreshEvent> events() { return Collections.unmodifiableList(new ArrayList<>(events)); }

    /** True when the held snapshot is missing or past half of its validity, so a refresh is due. */
    public synchronized boolean refreshDue() {
        if (held == null) return true;
        long half = (held.validUntil.toEpochMilli() - held.issuedAt.toEpochMilli()) / 2;
        return NodeClock.millis() >= held.issuedAt.toEpochMilli() + half;
    }

    /** The snapshot in use, or a fail-closed error when none is loaded or the one held has expired. */
    public synchronized RegistrySnapshot snapshot() throws RegistryException {
        if (held == null) throw new RegistryException(Reason.REGISTRY_UNAVAILABLE, "No registry snapshot has been loaded.");
        if (NodeClock.now().isAfter(held.validUntil)) throw new RegistryException(Reason.REGISTRY_EXPIRED, "The registry snapshot expired at " + held.validUntil + ".");
        return held;
    }

    /**
     * The node to route to, or a refusal (DIR-005): absent, SUSPENDED, REVOKED and RETIRED nodes are refused.
     * Successor routing for RETIRED nodes is not decided yet (spec decision D8), so it is refused here.
     */
    public RegistryNode requireRoutable(String nodeId) throws RegistryException {
        RegistryNode n = snapshot().node(nodeId);
        if (n == null) throw new RegistryException(Reason.UNKNOWN_PEER, "Node " + nodeId + " is not in the registry.");
        if (!n.routable()) throw new RegistryException(n.status == RegistryNode.Status.RETIRED ? Reason.UNKNOWN_PEER : Reason.PEER_SUSPENDED,
                "Node " + nodeId + " is " + n.status + ".");
        return n;
    }
}
