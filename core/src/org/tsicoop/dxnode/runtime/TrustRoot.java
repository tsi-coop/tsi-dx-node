package org.tsicoop.dxnode.runtime;

import org.tsicoop.dxnode.protocol.Reason;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.tsicoop.dxnode.artefact.ArtefactException;
import org.tsicoop.dxnode.artefact.Jwk;
import org.tsicoop.dxnode.artefact.KeyResolver;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.HashMap;
import java.util.Map;

/** The registry signer's public keys, pinned out of band: a JWKS file. Nothing else is ever accepted as a registry signer. */
public final class TrustRoot {

    private TrustRoot() {}

    public static KeyResolver load(Path file) throws IOException, ArtefactException {
        return from(new ObjectMapper().readTree(Files.readAllBytes(file)));
    }

    public static KeyResolver from(JsonNode jwks) throws ArtefactException {
        if (jwks == null || !jwks.path("keys").isArray() || jwks.get("keys").size() == 0) {
            throw new ArtefactException(Reason.BAD_REQUEST, "Trust root has no keys.");
        }
        Map<String, PublicKey> byKid = new HashMap<>();
        for (JsonNode k : jwks.get("keys")) {
            if (!k.hasNonNull("kid")) throw new ArtefactException(Reason.BAD_REQUEST, "Trust root key without kid.");
            byKid.put(k.get("kid").asText(), Jwk.fromJwk(k));
        }
        return byKid::get;
    }
}
