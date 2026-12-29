package org.tsicoop.dxnode.registry;

import java.io.IOException;

/** Where the compact registry JWS comes from. Phase 1 is a static file; the loader assumes no particular operator. */
@FunctionalInterface
public interface SnapshotSource {
    String fetch() throws IOException;
}
