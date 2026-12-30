package org.tsicoop.dxnode.devtools;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.tsicoop.dxnode.artefact.ArtefactKeyStore;
import org.tsicoop.dxnode.testsupport.MockRegistry;
import org.tsicoop.dxnode.testsupport.MutableClock;
import org.tsicoop.dxnode.testsupport.TestProfiles;

import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

/**
 * LOCAL DEVELOPMENT AND EXAMPLE SCRIPTS ONLY. Never shipped; lives in test sources.
 *
 * Writes what a node needs to take part in a local two-node run, using {@link MockRegistry}:
 *   registry.jws       the signed registry snapshot (valid 24 hours; test environment unless -Ddx.registry.environment=production)
 *   trust-root.json    the signer's public key as a JWKS (the node's pinned trust root)
 *   profile/1/*.json   the test profile (one file per role)
 *
 * The signer's private key is kept beside OUT_DIR, as OUT_DIR-signer.key, and reused. A running node keeps the trust
 * root it loaded at start, so a new key on every run would make it refuse every later snapshot.
 *
 * The registry lists node A as a fiduciary (DF) with node B as its declared processor (DP), and a placeholder CM
 * the fiduciary names as its intermediary (a DF must name one). The nodes' real identity public keys are read from
 * the PEM files given, so the registry matches the running nodes. It is NOT the registry used in conformance.
 *
 * Usage: DevRegistryTool OUT_DIR A_NODE_ID A_HOST A_KEY_PEM B_NODE_ID B_HOST B_KEY_PEM [SUSPENDED_NODE_ID]
 *   A_HOST, B_HOST  host or host:port as peers reach it
 *   *_KEY_PEM       a certificate or a public key, EC P-256
 *   SUSPENDED_NODE_ID  lists that node as SUSPENDED, to show a partner being cut off
 */
public final class DevRegistryTool {

    private DevRegistryTool() {}

    public static void main(String[] a) throws Exception {
        if (a.length != 7 && a.length != 8) {
            System.err.println("Usage: DevRegistryTool OUT_DIR A_NODE_ID A_HOST A_KEY_PEM B_NODE_ID B_HOST B_KEY_PEM [SUSPENDED_NODE_ID]");
            System.exit(2);
        }
        write(Paths.get(a[0]), a[1], a[2], Paths.get(a[3]), a[4], a[5], Paths.get(a[6]), a.length == 8 ? a[7] : null);
        System.out.println("Wrote registry, trust root and profile to " + a[0]);
    }

    public static void write(Path out, String aId, String aHost, Path aKey, String bId, String bHost, Path bKey) throws Exception {
        write(out, aId, aHost, aKey, bId, bHost, bKey, null);
    }

    public static void write(Path out, String aId, String aHost, Path aKey, String bId, String bHost, Path bKey,
                             String suspendedNodeId) throws Exception {
        Files.createDirectories(out);
        MutableClock clock = new MutableClock(Instant.now());
        MockRegistry reg = new MockRegistry(clock, out)
                .cm("cm-example", MockRegistry.CM_A, "cm.example.test")
                .df(aId, MockRegistry.CM_A, bId)
                .dp(bId)
                .transportKey(aId, publicKey(aKey))
                .transportKey(bId, publicKey(bKey))
                .validity(Duration.ofHours(24))
                .environment(System.getProperty("dx.registry.environment", "test"));
        // Re-running must give running nodes a snapshot newer than the one they hold: sequence by wall-clock seconds.
        reg.fqdn(aId, aHost).fqdn(bId, bHost).nextSequence(Instant.now().getEpochSecond());
        reg.signer(signerKeyFile(out.resolveSibling(out.getFileName() + "-signer.key")));
        if (suspendedNodeId != null) reg.suspend(suspendedNodeId);
        String jws = reg.publish();
        Files.write(out.resolve("registry.jws"), jws.getBytes(StandardCharsets.UTF_8));
        Files.delete(reg.file());   // the mock's own copy
        Files.write(out.resolve("trust-root.json"), reg.trustRootJwks().toString().getBytes(StandardCharsets.UTF_8));
        Path profile = Files.createDirectories(out.resolve("profile").resolve("1"));
        Files.write(profile.resolve("CM.json"), TestProfiles.cmPack("1").getBytes(StandardCharsets.UTF_8));
        Files.write(profile.resolve("DF.json"), TestProfiles.dfPack("1").getBytes(StandardCharsets.UTF_8));
        Files.write(profile.resolve("DP.json"), TestProfiles.dpPack("1").getBytes(StandardCharsets.UTF_8));
    }

    /** One key, as lines of kid, algorithm, PKCS#8 (Base64) and public JWK. Readable by its owner only. */
    private static ArtefactKeyStore.Persistence signerKeyFile(Path file) {
        return new ArtefactKeyStore.Persistence() {
            @Override public List<Stored> loadAll() throws Exception {
                if (!Files.exists(file)) return List.of();
                List<String> l = Files.readAllLines(file);
                return List.of(new Stored(l.get(0), l.get(1), Base64.getDecoder().decode(l.get(2)), new ObjectMapper().readTree(l.get(3)), false));
            }

            @Override public void save(String kid, String alg, byte[] privatePkcs8, ObjectNode publicJwk) throws Exception {
                if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                    Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
                }
                Files.write(file, List.of(kid, alg, Base64.getEncoder().encodeToString(privatePkcs8), publicJwk.toString()));
            }

            @Override public void markRetired(String kid) {
                throw new UnsupportedOperationException("The development signer is never retired.");
            }
        };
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
