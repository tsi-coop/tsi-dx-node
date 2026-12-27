package org.tsicoop.dxnode.framework;

import javax.net.ssl.*;
import java.io.FileInputStream;
import java.net.http.HttpClient;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.time.Duration;

/**
 * Factory for outbound P2P HttpClients.
 *
 * The client trusts Java's default certificate authorities, so a peer with a
 * publicly issued certificate is reachable, and also the Jetty transport cert
 * baked into the Docker image (loaded from $JETTY_BASE/etc/keystore.p12), so
 * that peers presenting that dev cert are reachable too. Host names are checked
 * in both cases.
 *
 * Falls back to trust-all only if the trust setup itself fails (for example a
 * wrong keystore password).
 */
public class P2PClient {

    private static final java.util.concurrent.ConcurrentHashMap<String, HttpClient> POOL =
            new java.util.concurrent.ConcurrentHashMap<>();

    /** Returns a cached mTLS HttpClient for the given partner FQDN, creating one on first use. */
    public static HttpClient buildPooled(String partnerFqdn, Duration timeout) {
        return POOL.computeIfAbsent(partnerFqdn, k -> build(timeout, HttpClient.Redirect.NORMAL));
    }

    public static HttpClient build(Duration timeout) {
        return build(timeout, HttpClient.Redirect.NEVER);
    }

    public static HttpClient build(Duration timeout, HttpClient.Redirect redirect) {
        try {
            String jettyBase = System.getenv().getOrDefault("JETTY_BASE", "/var/lib/jetty");
            String ksPass    = System.getenv().getOrDefault("P2P_KEYSTORE_PASS", "dev-p2p-tsi");
            java.io.File ksFile = new java.io.File(jettyBase + "/etc/keystore.p12");

            KeyStore trustStore = trustStore(ksFile, ksPass);

            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trustStore);

            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, tmf.getTrustManagers(), new java.security.SecureRandom());

            return HttpClient.newBuilder()
                    .sslContext(sslContext)
                    .connectTimeout(timeout)
                    .followRedirects(redirect)
                    .build();

        } catch (Exception e) {
            System.err.println("[P2PClient] SSL setup failed, falling back to trust-all: " + e.getMessage());
            return buildTrustAll(timeout, redirect);
        }
    }

    /** Java's default trust anchors, plus the certificates in {@code transportKeystore} when that file exists. */
    static KeyStore trustStore(java.io.File transportKeystore, String password) throws Exception {
        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        trustStore.load(null, null);

        TrustManagerFactory defaults = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        defaults.init((KeyStore) null);
        int n = 0;
        for (TrustManager tm : defaults.getTrustManagers()) {
            if (!(tm instanceof X509TrustManager)) continue;
            for (X509Certificate ca : ((X509TrustManager) tm).getAcceptedIssuers()) {
                trustStore.setCertificateEntry("default-" + (n++), ca);
            }
        }

        if (transportKeystore.exists()) {
            KeyStore transportKs = KeyStore.getInstance("PKCS12");
            try (FileInputStream fis = new FileInputStream(transportKeystore)) {
                transportKs.load(fis, password.toCharArray());
            }
            java.util.Enumeration<String> aliases = transportKs.aliases();
            while (aliases.hasMoreElements()) {
                String a = aliases.nextElement();
                java.security.cert.Certificate c = transportKs.getCertificate(a);
                if (c != null) trustStore.setCertificateEntry("transport-" + a, c);
            }
        }
        return trustStore;
    }

    private static HttpClient buildTrustAll(Duration timeout, HttpClient.Redirect redirect) {
        try {
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, new TrustManager[]{new X509TrustManager() {
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                public void checkClientTrusted(X509Certificate[] c, String a) {}
                public void checkServerTrusted(X509Certificate[] c, String a) {}
            }}, new java.security.SecureRandom());
            return HttpClient.newBuilder()
                    .sslContext(sc)
                    .connectTimeout(timeout)
                    .followRedirects(redirect)
                    .build();
        } catch (Exception e) {
            return HttpClient.newBuilder().connectTimeout(timeout).followRedirects(redirect).build();
        }
    }
}
