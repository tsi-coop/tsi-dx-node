package org.tsicoop.dxnode.framework;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.File;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import static org.junit.jupiter.api.Assertions.*;

/** The outbound client trusts Java's public authorities as well as the image's transport certificate. */
class P2PClientTrustTest {

    @TempDir Path dir;

    private static int publicAuthorities() throws Exception {
        TrustManagerFactory f = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        f.init((KeyStore) null);
        return ((X509TrustManager) f.getTrustManagers()[0]).getAcceptedIssuers().length;
    }

    @Test
    void withoutATransportKeystore_theDefaultAuthoritiesAreTrusted() throws Exception {
        assertTrue(publicAuthorities() > 0);
        assertEquals(publicAuthorities(), P2PClient.trustStore(dir.resolve("absent.p12").toFile(), "x").size());
    }

    @Test
    void theTransportCertificateIsAddedToThem() throws Exception {
        File ks = dir.resolve("keystore.p12").toFile();
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        Process p = new ProcessBuilder(keytool, "-genkeypair", "-alias", "node", "-keyalg", "EC", "-dname", "CN=localhost",
                "-storetype", "PKCS12", "-keystore", ks.getPath(), "-storepass", "test-pass-123").inheritIO().start();
        assertEquals(0, p.waitFor());

        KeyStore trust = P2PClient.trustStore(ks, "test-pass-123");
        assertEquals(publicAuthorities() + 1, trust.size());
        assertNotNull(trust.getCertificate("transport-node"));
    }

    @Test
    void whenTrustSetupFails_noPeerIsTrusted() throws Exception {
        File ks = dir.resolve("server.p12").toFile();
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        Process p = new ProcessBuilder(keytool, "-genkeypair", "-alias", "node", "-keyalg", "EC", "-dname", "CN=localhost",
                "-ext", "SAN=dns:localhost", "-storetype", "PKCS12", "-keystore", ks.getPath(), "-storepass", "test-pass-123").inheritIO().start();
        assertEquals(0, p.waitFor());

        KeyStore keys = KeyStore.getInstance(ks, "test-pass-123".toCharArray());
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keys, "test-pass-123".toCharArray());
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(kmf.getKeyManagers(), null, null);
        HttpsServer server = HttpsServer.create(new InetSocketAddress("localhost", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(tls));
        server.createContext("/", x -> { x.sendResponseHeaders(204, -1); x.close(); });
        server.start();
        try {
            HttpRequest get = HttpRequest.newBuilder(URI.create("https://localhost:" + server.getAddress().getPort() + "/")).build();
            HttpClient good = P2PClient.build(ks, "test-pass-123", Duration.ofSeconds(5), HttpClient.Redirect.NEVER);
            assertEquals(204, good.send(get, HttpResponse.BodyHandlers.discarding()).statusCode());

            HttpClient broken = P2PClient.build(ks, "wrong-password", Duration.ofSeconds(5), HttpClient.Redirect.NEVER);
            assertThrows(SSLHandshakeException.class, () -> broken.send(get, HttpResponse.BodyHandlers.discarding()));
        } finally {
            server.stop(0);
        }
    }
}
