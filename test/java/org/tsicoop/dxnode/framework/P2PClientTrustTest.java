package org.tsicoop.dxnode.framework;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Collections;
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
}
