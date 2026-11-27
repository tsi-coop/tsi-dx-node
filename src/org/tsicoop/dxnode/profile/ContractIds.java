package org.tsicoop.dxnode.profile;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.UUID;

/**
 * The id of a service contract: a name-based UUID, version 5 (RFC 4122, SHA-1), so any node can compute any
 * partner's contract id without a lookup or an invitation.
 *
 *   namespace 99f8fe07-6f09-5ea5-8ff1-cb63ce471299
 *   name      {@code <profile_version>|<service>|<owner node_id>}, UTF-8, case-sensitive, no trimming
 *
 * Java's {@code UUID.nameUUIDFromBytes} is version 3 (MD5) and cannot be used here.
 */
public final class ContractIds {

    public static final UUID NAMESPACE = UUID.fromString("99f8fe07-6f09-5ea5-8ff1-cb63ce471299");

    private ContractIds() {}

    public static UUID forService(String profileVersion, String service, String ownerNodeId) {
        return v5(NAMESPACE, profileVersion + "|" + service + "|" + ownerNodeId);
    }

    static UUID v5(UUID namespace, String name) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(ByteBuffer.allocate(16).putLong(namespace.getMostSignificantBits()).putLong(namespace.getLeastSignificantBits()).array());
            byte[] h = sha1.digest(name.getBytes(StandardCharsets.UTF_8));
            h[6] = (byte) ((h[6] & 0x0f) | 0x50);   // version 5
            h[8] = (byte) ((h[8] & 0x3f) | 0x80);   // RFC 4122 variant
            ByteBuffer b = ByteBuffer.wrap(h, 0, 16);
            return new UUID(b.getLong(), b.getLong());
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
