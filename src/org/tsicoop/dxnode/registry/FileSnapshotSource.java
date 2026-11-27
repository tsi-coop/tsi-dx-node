package org.tsicoop.dxnode.registry;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Reads the registry snapshot from a file (the phase 1 source). */
public final class FileSnapshotSource implements SnapshotSource {
    private final Path path;
    public FileSnapshotSource(Path path) { this.path = path; }
    @Override public String fetch() throws IOException { return new String(Files.readAllBytes(path), StandardCharsets.UTF_8).trim(); }
}
