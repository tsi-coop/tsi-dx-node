package org.tsicoop.dxnode.runtime;

import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import org.tsicoop.dxnode.artefact.KeyResolver;
import org.tsicoop.dxnode.profile.ProfileSet;
import org.tsicoop.dxnode.registry.FileSnapshotSource;
import org.tsicoop.dxnode.registry.RegistryClient;
import org.tsicoop.dxnode.framework.PoolDB;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Starts the registry and profile runtime. The node may be initialised (given its id and role) after the server
 * starts, so the runtime is built on the first tick at which {@code node_config} exists, then ticked every poll
 * interval. With no registry configured the node logs it once and keeps refusing peer calls.
 */
public class RuntimeStarter implements ServletContextListener {

    private ScheduledExecutorService scheduler;
    private NodeRuntimeConfig config;
    private KeyResolver trustRoot;
    private ProfileSet profiles;
    private NodeRuntime runtime;
    private String lastLoadProblem;

    @Override
    public void contextInitialized(ServletContextEvent sce) {
        try {
            config = NodeRuntimeConfig.fromEnv(System.getenv());
            if (config == null) {
                System.err.println("[Runtime] No registry configured (TSI_DX_NODE_REGISTRY_FILE, _REGISTRY_TRUST_ROOT, _PROFILE_DIR). All peer calls will be refused.");
                return;
            }
            System.out.println("[Runtime] Registry " + config.registryFile + ", trust root " + config.trustRootFile
                    + ", profile " + config.profileDir + ", mode " + config.mode);
        } catch (Exception e) {
            System.err.println("[Runtime] Invalid runtime settings: " + e.getMessage() + ". All peer calls will be refused.");
            return;
        }
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> { Thread t = new Thread(r, "dx-registry"); t.setDaemon(true); return t; });
        scheduler.scheduleWithFixedDelay(this::tick, 5, config.pollSeconds, TimeUnit.SECONDS);
    }

    private void tick() {
        try {
            // The trust root and profile may be put in place after the server starts, so they are loaded here and retried.
            // Until both load, the node has no trust source and every peer call stays refused.
            if (trustRoot == null || profiles == null) {
                try {
                    trustRoot = TrustRoot.load(config.trustRootFile);
                    profiles = ProfileSet.load(config.profileDir);
                    System.out.println("[Runtime] Loaded trust root and profile versions " + profiles.versions());
                } catch (Exception e) {
                    trustRoot = null; profiles = null;
                    if (!String.valueOf(e.getMessage()).equals(lastLoadProblem)) {
                        lastLoadProblem = String.valueOf(e.getMessage());
                        System.err.println("[Runtime] Waiting for trust root and profile: " + lastLoadProblem);
                    }
                    return;
                }
            }
            if (runtime == null) {
                org.tsicoop.dxnode.protocol.StoredProtocol.verify();
                String[] id = nodeIdAndRole();
                if (id == null) return;                       // not initialised yet
                RegistryClient client = new RegistryClient(trustRoot, new FileSnapshotSource(config.registryFile), config.mode);
                runtime = new NodeRuntime(client, profiles, id[0], id[1]);
                RuntimeHolder.install(runtime, config.peerScheme);
            }
            runtime.tick();
            if (config.mode == RegistryClient.Mode.PRODUCTION) org.tsicoop.dxnode.framework.PeerTls.publish();
            if (runtime.lastProblem() != null) System.err.println("[Runtime] " + runtime.lastProblem());
        } catch (Exception e) {
            System.err.println("[Runtime] tick failed: " + e.getMessage());
        }
    }

    private static String[] nodeIdAndRole() throws Exception {
        PoolDB pool = new PoolDB(); Connection c = null; PreparedStatement ps = null; ResultSet rs = null;
        try {
            c = pool.getConnection();
            ps = c.prepareStatement("SELECT node_id, node_role FROM node_config LIMIT 1");
            rs = ps.executeQuery();
            return rs.next() ? new String[]{rs.getString(1), org.tsicoop.dxnode.protocol.Protocol.require().parseRole(rs.getString(2))} : null;
        } finally { pool.cleanup(rs, ps, c); }
    }

    @Override
    public void contextDestroyed(ServletContextEvent sce) {
        if (scheduler != null) scheduler.shutdownNow();
        RuntimeHolder.clear();
    }
}
