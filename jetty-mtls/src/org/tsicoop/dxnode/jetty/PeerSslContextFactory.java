package org.tsicoop.dxnode.jetty;

import org.eclipse.jetty.util.ssl.SslContextFactory;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509ExtendedTrustManager;
import java.net.Socket;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.CRL;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Jetty's TLS settings for a DX Node. Outside {@code production} mode it behaves exactly as Jetty's own.
 *
 * In production mode the HTTPS port asks for a client certificate and accepts one only if its key is listed in the
 * current registry, and presents the node's own identity certificate. A caller without a certificate still connects,
 * because the console and client API need none; the application refuses it any peer call.
 *
 * The node's key is in the database and its registry is read by the web application, which the server cannot see.
 * The application hands both over as JDK types in {@link System#getProperties()}, so nothing private is written to disk.
 */
public class PeerSslContextFactory extends SslContextFactory.Server {

    /** A {@code Supplier<Object[]>} giving {@code {PrivateKey, X509Certificate[]}}, or null before the node has a key. */
    static final String IDENTITY = "dx.mtls.identity";
    /** A {@code Predicate<byte[]>} over an encoded public key: true if the registry lists it for an active peer. */
    static final String PEER_KEY = "dx.mtls.peerKey";
    private static final String ALIAS = "dx-identity";

    private final boolean production;

    public PeerSslContextFactory() {
        this("production".equalsIgnoreCase(String.valueOf(System.getenv("TSI_DX_NODE_MODE")).trim()));
    }

    public PeerSslContextFactory(boolean production) { this.production = production; }

    @Override
    protected void doStart() throws Exception {
        if (production) setWantClientAuth(true);
        super.doStart();
    }

    @Override
    protected TrustManager[] getTrustManagers(KeyStore trustStore, Collection<? extends CRL> crls) throws Exception {
        return production ? new TrustManager[]{new RegistryKeys()} : super.getTrustManagers(trustStore, crls);
    }

    @Override
    protected KeyManager[] getKeyManagers(KeyStore keyStore) throws Exception {
        KeyManager[] managers = super.getKeyManagers(keyStore);
        if (!production || managers == null) return managers;
        KeyManager[] out = managers.clone();
        for (int i = 0; i < out.length; i++) {
            if (out[i] instanceof X509ExtendedKeyManager) out[i] = new Identity((X509ExtendedKeyManager) out[i]);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Object[] identity() {
        Object s = System.getProperties().get(IDENTITY);
        return s instanceof Supplier ? ((Supplier<Object[]>) s).get() : null;
    }

    /** The node's identity once it has one; until then the certificate in the keystore, which no peer accepts. */
    private static final class Identity extends X509ExtendedKeyManager {
        private final X509ExtendedKeyManager keystore;

        Identity(X509ExtendedKeyManager keystore) { this.keystore = keystore; }

        private static boolean fits(String keyType, Object[] id) {
            return id != null && ((PrivateKey) id[0]).getAlgorithm().equalsIgnoreCase(keyType);
        }

        @Override public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
            Object[] id = identity();
            if (id == null) return keystore.chooseEngineServerAlias(keyType, issuers, engine);
            return fits(keyType, id) ? ALIAS : null;
        }

        @Override public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
            Object[] id = identity();
            if (id == null) return keystore.chooseServerAlias(keyType, issuers, socket);
            return fits(keyType, id) ? ALIAS : null;
        }

        @Override public X509Certificate[] getCertificateChain(String alias) {
            if (!ALIAS.equals(alias)) return keystore.getCertificateChain(alias);
            Object[] id = identity();
            return id == null ? null : (X509Certificate[]) id[1];
        }

        @Override public PrivateKey getPrivateKey(String alias) {
            if (!ALIAS.equals(alias)) return keystore.getPrivateKey(alias);
            Object[] id = identity();
            return id == null ? null : (PrivateKey) id[0];
        }

        @Override public String[] getServerAliases(String keyType, Principal[] issuers) { return keystore.getServerAliases(keyType, issuers); }
        @Override public String[] getClientAliases(String keyType, Principal[] issuers) { return null; }
        @Override public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) { return null; }
    }

    /** Trusts a client certificate by its key alone: the registry, not a certificate authority, says who a peer is. */
    private static final class RegistryKeys extends X509ExtendedTrustManager {
        @SuppressWarnings("unchecked")
        private static void check(X509Certificate[] chain) throws CertificateException {
            Object p = System.getProperties().get(PEER_KEY);
            if (chain == null || chain.length == 0 || !(p instanceof Predicate)
                    || !((Predicate<byte[]>) p).test(chain[0].getPublicKey().getEncoded())) {
                throw new CertificateException("The certificate's key is not listed in the registry for an active node.");
            }
        }

        @Override public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException { check(c); }
        @Override public void checkClientTrusted(X509Certificate[] c, String a, Socket s) throws CertificateException { check(c); }
        @Override public void checkClientTrusted(X509Certificate[] c, String a, SSLEngine e) throws CertificateException { check(c); }
        @Override public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { refuse(); }
        @Override public void checkServerTrusted(X509Certificate[] c, String a, Socket s) throws CertificateException { refuse(); }
        @Override public void checkServerTrusted(X509Certificate[] c, String a, SSLEngine e) throws CertificateException { refuse(); }
        @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }

        private static void refuse() throws CertificateException { throw new CertificateException("This side only accepts clients."); }
    }
}
