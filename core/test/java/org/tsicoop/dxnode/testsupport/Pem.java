package org.tsicoop.dxnode.testsupport;

import java.security.Key;
import java.util.Base64;

/** Minimal PEM encoding for generated test keys. */
public final class Pem {
    private Pem() {}

    public static String privateKey(Key k) { return wrap("PRIVATE KEY", k.getEncoded()); }
    public static String publicKey(Key k)  { return wrap("PUBLIC KEY", k.getEncoded()); }

    private static String wrap(String type, byte[] der) {
        return "-----BEGIN " + type + "-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der)
                + "\n-----END " + type + "-----\n";
    }
}
