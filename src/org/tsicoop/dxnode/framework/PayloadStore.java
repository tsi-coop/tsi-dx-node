package org.tsicoop.dxnode.framework;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

/**
 * Where a transfer's payload file lives: {@code <storage>/<transfer_id>/<file_name>}.
 *
 * Each transfer has its own directory, so two transfers with the same file name never overwrite each other. Releases
 * before 0.5.0 stored the file directly in the storage directory; a transfer with no directory of its own is one of
 * those and is still found there. The directory is kept when the file is purged, so a purged transfer can never pick up
 * an older file of the same name.
 */
public final class PayloadStore {

    private PayloadStore() {}

    /** The path to write this transfer's payload to, creating its directory. */
    public static Path create(String storageDir, UUID transferId, String fileName) throws IOException {
        SafeFilePath.requireSafeName(fileName);
        Path dir = directory(storageDir, transferId);
        Files.createDirectories(dir);
        return SafeFilePath.resolve(dir.toString(), fileName);
    }

    /** Where this transfer's payload is, whether or not the file still exists. */
    public static Path locate(String storageDir, UUID transferId, String fileName) {
        Path dir = directory(storageDir, transferId);
        return SafeFilePath.resolve(Files.isDirectory(dir) ? dir.toString() : storageDir, fileName);
    }

    private static Path directory(String storageDir, UUID transferId) {
        return SafeFilePath.resolve(storageDir, transferId.toString());
    }
}
