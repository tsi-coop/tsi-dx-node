package org.tsicoop.dxnode.devtools;

import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.tsicoop.dxnode.testsupport.MockRegistry;
import org.tsicoop.dxnode.testsupport.MutableClock;
import org.tsicoop.dxnode.testsupport.TestProfiles;

import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;

/**
 * LOCAL DEVELOPMENT AND EXAMPLE SCRIPTS ONLY. Never shipped; lives in test sources.
 *
 * Writes what a node needs to take part in a local two-node run, using {@link MockRegistry}:
 *   registry.jws       the signed registry snapshot (test environment, valid 24 hours)
 *   trust-root.json    the signer's public key as a JWKS (the node's pinned trust root)
 *   profile/1/*.json   the test profile (one file per role)
 *
 * The registry lists node A as a fiduciary (DF) with node B as its declared processor (DP), and a placeholder CM
 * the fiduciary names as its intermediary (a DF must name one). The nodes' real identity public keys are read from
 * the PEM files given, so the registry matches the running nodes. It is NOT the registry used in conformance.
 *
 * Usage: DevRegistryTool OUT_DIR A_NODE_ID A_HOST A_KEY_PEM B_NODE_ID B_HOST B_KEY_PEM
 *   A_HOST, B_HOST  host or host:port as peers reach it
 *   *_KEY_PEM       a certificate or a public key, EC P-256
 */
public final class DevRegistryTool {

    private DevRegistryTool() {}

    public static void main(String[] a) throws Exception {
        if (a.length != 7) {
            System.err.println("Usage: DevRegistryTool OUT_DIR A_NODE_ID A_HOST A_KEY_PEM B_NODE_ID B_HOST B_KEY_PEM");
            System.exit(2);
        }
        write(Paths.get(a[0]), a[1], a[2], Paths.get(a[3]), a[4], a[5], Paths.get(a[6]));
        System.out.println("Wrote registry, trust root and profile to " + a[0]);
    }

    public static void write(Path out, String aId, String aHost, Path aKey, String bId, String bHost, Path bKey) throws Exception {
        Files.createDirectories(out);
        MutableClock clock = new MutableClock(Instant.now());
        MockRegistry reg = new MockRegistry(clock, out)
                .cm("cm-example", MockRegistry.CM_A, "cm.example.test")
                .df(aId, MockRegistry.CM_A, bId)
                .dp(bId)
                .transportKey(aId, publicKey(aKey))
                .transportKey(bId, publicKey(bKey))
                .validity(Duration.ofHours(24));
        // Re-running must give running nodes a snapshot newer than the one they hold: sequence by wall-clock seconds.
        reg.fqdn(aId, aHost).fqdn(bId, bHost).nextSequence(Instant.now().getEpochSecond());
        String jws = reg.publish();
        Files.write(out.resolve("registry.jws"), jws.getBytes(StandardCharsets.UTF_8));
        Files.write(out.resolve("trust-root.json"), reg.trustRootJwks().toString().getBytes(StandardCharsets.UTF_8));
        Path profile = Files.createDirectories(out.resolve("profile").resolve("1"));
        Files.write(profile.resolve("CM.json"), TestProfiles.cmPack("1").getBytes(StandardCharsets.UTF_8));
        Files.write(profile.resolve("DF.json"), TestProfiles.dfPack("1").getBytes(StandardCharsets.UTF_8));
        Files.write(profile.resolve("DP.json"), TestProfiles.dpPack("1").getBytes(StandardCharsets.UTF_8));
    }

    static PublicKey publicKey(Path pem) throws Exception {
        JcaPEMKeyConverter conv = new JcaPEMKeyConverter().setProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        try (PEMParser p = new PEMParser(new StringReader(new String(Files.readAllBytes(pem), StandardCharsets.UTF_8)))) {
            Object o = p.readObject();
            if (o instanceof X509CertificateHolder) return conv.getPublicKey(((X509CertificateHolder) o).getSubjectPublicKeyInfo());
            if (o instanceof SubjectPublicKeyInfo) return conv.getPublicKey((SubjectPublicKeyInfo) o);
        }
        throw new IllegalArgumentException(pem + " is neither a certificate nor a public key.");
    }
}
