package org.tsicoop.dxnode.artefact;

import java.security.PublicKey;

/** Finds the public key for a key id. In the node this reads the registry's artefact_jwks. Returns null when unknown. */
@FunctionalInterface
public interface KeyResolver {
    PublicKey resolve(String kid);
}
