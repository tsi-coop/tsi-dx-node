package org.tsicoop.dxnode.framework;

import jakarta.servlet.http.HttpServletRequest;
import org.tsicoop.dxnode.artefact.Jwk;
import org.tsicoop.dxnode.registry.RegistryClient;
import org.tsicoop.dxnode.registry.RegistryException;
import org.tsicoop.dxnode.registry.RegistryNode;
import org.tsicoop.dxnode.runtime.NodeRuntime;
import org.tsicoop.dxnode.runtime.RuntimeHolder;

import javax.net.ssl.*;
import java.io.ByteArrayInputStream;
import java.net.Socket;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Mutual TLS between nodes (plan section 12), used in {@code production} mode only.
 *
 * Both ends present the node's identity certificate, and each accepts the other only for the transport key the current
 * registry lists. Certificate authorities, names and dates play no part: the registry is the only trust source. Message
 * signatures and the registry checks stay as they are; this adds to them.
 *
 * The server side is Jetty's ({@code PeerSslContextFactory}). It reads the node's key and the registry from
 * {@link System#getProperties()}, which {@link #publish()} fills.
 */
public final class PeerTls {

    private static volatile Identity identity;
    private static final ConcurrentHashMap<String, HttpClient> CLIENTS = new ConcurrentHashMap<>();

    private PeerTls() {}

    static final class Identity {
        final PrivateKey key; final X509Certificate cert; final String fingerprint;
        Identity(PrivateKey key, X509Certificate cert) throws Exception {
            this.key = key; this.cert = cert;
            this.fingerprint = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
        }
    }

    /** True when this node is running in production mode. */
    public static boolean required() {
        try {
            return RuntimeHolder.require().client().mode() == RegistryClient.Mode.PRODUCTION;
        } catch (RegistryException noRuntime) {
            return false;   // with no runtime every peer call is refused anyway
        }
    }

    /** Hands the server side what it needs, and reads the active identity. Called by the runtime on every tick. */
    public static void publish() {
        reloadIdentity();
        System.getProperties().put("dx.mtls.identity", (Supplier<Object[]>) () -> {
            Identity id = identity;
            return id == null ? null : new Object[]{id.key, new X509Certificate[]{id.cert}};
        });
        System.getProperties().put("dx.mtls.peerKey", (Predicate<byte[]>) PeerTls::listedPeerKey);
    }

    /** Reads the active transport key from the database. Also called when an administrator activates a new one. */
    public static void reloadIdentity() {
        PoolDB pool = null; Connection c = null; PreparedStatement ps = null; ResultSet rs = null;
        try {
            pool = new PoolDB();
            c = pool.getConnection();
            ps = c.prepareStatement("SELECT private_key_pem, certificate_pem FROM node_certificates WHERE is_active ORDER BY created_at DESC LIMIT 1");
            rs = ps.executeQuery();
            identity = rs.next() ? identityOf(rs.getString(1), rs.getString(2)) : null;
        } catch (Exception e) {
            identity = null;
            System.err.println("[PeerTls] Could not load the node's identity, peers will be refused: " + e.getMessage());
        } finally { if (pool != null) pool.cleanup(rs, ps, c); }
    }

    /** As plain JDK objects, which both the server and the client TLS code accept. */
    static Identity identityOf(String privateKeyPem, String certificatePem) throws Exception {
        PrivateKey parsed = PKIUtil.parsePrivateKeyPem(privateKeyPem);
        String algorithm = parsed.getAlgorithm().startsWith("EC") ? "EC" : parsed.getAlgorithm();
        PrivateKey key = KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(parsed.getEncoded()));
        X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(certificatePem.getBytes(StandardCharsets.US_ASCII)));
        return new Identity(key, cert);
    }

    private static byte[] registryKey(RegistryNode n) {
        try {
            return Jwk.fromJwk(n.transportPublicKey).getEncoded();
        } catch (Exception e) {
            return null;
        }
    }

    /** True if the current registry lists this key for a node other than this one that may be routed to. */
    static boolean listedPeerKey(byte[] encoded) {
        try {
            NodeRuntime r = RuntimeHolder.require();
            for (RegistryNode n : r.client().snapshot().nodes()) {
                if (!n.nodeId.equals(r.localNodeId()) && n.routable() && !isQuickTunnel(n.fqdn) && Arrays.equals(encoded, registryKey(n))) return true;
            }
        } catch (RegistryException expiredOrMissing) {
            // fail closed
        }
        return false;
    }

    /** A quick tunnel ends TLS at Cloudflare, so it has no place in production (MTLS-007). */
    public static boolean isQuickTunnel(String fqdn) {
        if (fqdn == null) return false;
        String host = fqdn.trim().toLowerCase().replaceFirst(":\\d+$", "").replaceFirst("\\.$", "");
        return host.equals("trycloudflare.com") || host.endsWith(".trycloudflare.com");
    }

    /**
     * For an incoming peer call whose signature is already verified: in production mode the connection must carry a client
     * certificate with the signer's registry key. Returns null when acceptable, or the reason to refuse. It is checked on
     * every request, so a suspension or a new key also applies to connections that are already open.
     */
    public static String checkCaller(HttpServletRequest req, String signerNodeId) {
        if (!required()) return null;
        Object attr = req.getAttribute("jakarta.servlet.request.X509Certificate");
        if (!(attr instanceof X509Certificate[]) || ((X509Certificate[]) attr).length == 0) {
            return "Peer calls in production need a client certificate (mutual TLS).";
        }
        try {
            RegistryNode n = RuntimeHolder.require().client().requireRoutable(signerNodeId);
            if (!Arrays.equals(((X509Certificate[]) attr)[0].getPublicKey().getEncoded(), registryKey(n))) {
                return "The client certificate's key is not the one the registry lists for the signer.";
            }
            return null;
        } catch (RegistryException e) {
            return e.getMessage();
        }
    }

    /**
     * The client to call {@code nodeId} with: {@code otherwise} outside production mode, else one that presents this
     * node's certificate and accepts only the key the registry lists for that node. Redirects are not followed.
     */
    public static HttpClient clientFor(String nodeId, HttpClient otherwise) throws Exception {
        if (!required()) return otherwise;
        RegistryNode peer = RuntimeHolder.require().client().requireRoutable(nodeId);
        if (isQuickTunnel(peer.fqdn)) throw new IllegalStateException("A trycloudflare.com address is refused in production: " + nodeId + ".");
        if (identity == null) reloadIdentity();
        Identity own = identity;
        if (own == null) throw new IllegalStateException("This node has no active transport key, so it cannot connect to " + nodeId + ".");
        // A new key on either side gives a new client, so no earlier TLS session is reused.
        String cacheKey = nodeId + "|" + peer.fqdn + "|" + Base64.getEncoder().encodeToString(registryKey(peer)) + "|" + own.fingerprint;
        HttpClient cached = CLIENTS.get(cacheKey);
        if (cached != null) return cached;
        HttpClient made = client(own, () -> {
            try {
                return registryKey(RuntimeHolder.require().client().requireRoutable(nodeId));
            } catch (RegistryException refused) {
                return null;
            }
        });
        HttpClient raced = CLIENTS.putIfAbsent(cacheKey, made);
        return raced != null ? raced : made;
    }

    /** A client that presents {@code own} and accepts only a server holding the key {@code expected} gives at handshake time. */
    static HttpClient client(Identity own, Supplier<byte[]> expected) throws Exception {
        X509ExtendedKeyManager keys = new X509ExtendedKeyManager() {
            @Override public String chooseClientAlias(String[] types, Principal[] issuers, Socket s) { return "dx-identity"; }
            @Override public String chooseEngineClientAlias(String[] types, Principal[] issuers, SSLEngine e) { return "dx-identity"; }
            @Override public X509Certificate[] getCertificateChain(String alias) { return new X509Certificate[]{own.cert}; }
            @Override public PrivateKey getPrivateKey(String alias) { return own.key; }
            @Override public String[] getClientAliases(String type, Principal[] issuers) { return new String[]{"dx-identity"}; }
            @Override public String[] getServerAliases(String type, Principal[] issuers) { return null; }
            @Override public String chooseServerAlias(String type, Principal[] issuers, Socket s) { return null; }
        };
        // An "extended" trust manager does its own name checks. Here the pinned key replaces them.
        X509ExtendedTrustManager pinned = new X509ExtendedTrustManager() {
            private void check(X509Certificate[] chain) throws CertificateException {
                byte[] want = expected.get();
                if (want == null || chain == null || chain.length == 0 || !Arrays.equals(chain[0].getPublicKey().getEncoded(), want)) {
                    throw new CertificateException("The server's key is not the one the registry lists for this node.");
                }
            }
            @Override public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { check(c); }
            @Override public void checkServerTrusted(X509Certificate[] c, String a, Socket s) throws CertificateException { check(c); }
            @Override public void checkServerTrusted(X509Certificate[] c, String a, SSLEngine e) throws CertificateException { check(c); }
            @Override public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException { throw new CertificateException("Client side only."); }
            @Override public void checkClientTrusted(X509Certificate[] c, String a, Socket s) throws CertificateException { throw new CertificateException("Client side only."); }
            @Override public void checkClientTrusted(X509Certificate[] c, String a, SSLEngine e) throws CertificateException { throw new CertificateException("Client side only."); }
            @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        };
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(new KeyManager[]{keys}, new TrustManager[]{pinned}, new java.security.SecureRandom());
        return HttpClient.newBuilder().sslContext(tls).connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }
}
