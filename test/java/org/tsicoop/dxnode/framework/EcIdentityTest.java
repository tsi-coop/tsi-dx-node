package org.tsicoop.dxnode.framework;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.tsicoop.dxnode.testsupport.Pem;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;

/** The existing certificate flow accepts an EC P-256 identity, which is what the registry lists as the transport key (C11, C13). */
class EcIdentityTest {

    private static KeyPair ec() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        return g.generateKeyPair();
    }

    private static String selfSigned(KeyPair kp, String cn) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(new X500Name("CN=" + cn), BigInteger.valueOf(System.nanoTime()),
                new Date(System.currentTimeMillis() - 60_000), new Date(System.currentTimeMillis() + 86_400_000L), new X500Name("CN=" + cn), kp.getPublic());
        X509Certificate c = new JcaX509CertificateConverter().setProvider("BC")
                .getCertificate(b.build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(kp.getPrivate())));
        return "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(c.getEncoded()) + "\n-----END CERTIFICATE-----\n";
    }

    @Test
    void ecCertificate_matchesItsPrivateKey_andNotAnotherOne() throws Exception {
        KeyPair mine = ec(), other = ec();
        String cert = selfSigned(mine, "node-a-server-1");
        assertTrue(PKIUtil.isCertificatePrivateKeyMatch(cert, Pem.privateKey(mine.getPrivate())));
        assertFalse(PKIUtil.isCertificatePrivateKeyMatch(cert, Pem.privateKey(other.getPrivate())));
        assertEquals("node-a-server-1", PKIUtil.getCertificateDetails(cert).get("common_name"));
    }
}
