package org.tsicoop.dxnode.artefact;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.tsicoop.dxnode.framework.PoolDB;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/** Keeps the artefact keys in the {@code artefact_keys} table (db/09_node_keys.sql). */
public final class ArtefactKeyDb implements ArtefactKeyStore.Persistence {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Override
    public List<Stored> loadAll() throws Exception {
        PoolDB pool = new PoolDB(); Connection c = null; PreparedStatement ps = null; ResultSet rs = null;
        List<Stored> out = new ArrayList<>();
        try {
            c = pool.getConnection();
            ps = c.prepareStatement("SELECT kid, alg, private_key_pem, public_jwk, status FROM artefact_keys ORDER BY created_at, kid");
            rs = ps.executeQuery();
            while (rs.next()) {
                out.add(new Stored(rs.getString(1), rs.getString(2), fromPem(rs.getString(3)),
                        MAPPER.readTree(rs.getString(4)), "Retired".equals(rs.getString(5))));
            }
        } finally { pool.cleanup(rs, ps, c); }
        return out;
    }

    @Override
    public void save(String kid, String alg, byte[] privatePkcs8, ObjectNode publicJwk) throws Exception {
        PoolDB pool = new PoolDB(); Connection c = null; PreparedStatement ps = null;
        try {
            c = pool.getConnection();
            ps = c.prepareStatement("INSERT INTO artefact_keys (kid, alg, private_key_pem, public_jwk) VALUES (?, ?, ?, ?::jsonb)");
            ps.setString(1, kid); ps.setString(2, alg); ps.setString(3, toPem(privatePkcs8)); ps.setString(4, publicJwk.toString());
            ps.executeUpdate();
        } finally { pool.cleanup(null, ps, c); }
    }

    @Override
    public void markRetired(String kid) throws Exception {
        PoolDB pool = new PoolDB(); Connection c = null; PreparedStatement ps = null;
        try {
            c = pool.getConnection();
            ps = c.prepareStatement("UPDATE artefact_keys SET status = 'Retired', retired_at = COALESCE(retired_at, NOW()) WHERE kid = ?");
            ps.setString(1, kid);
            ps.executeUpdate();
        } finally { pool.cleanup(null, ps, c); }
    }

    static String toPem(byte[] der) {
        return "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der) + "\n-----END PRIVATE KEY-----";
    }

    static byte[] fromPem(String pem) {
        return Base64.getMimeDecoder().decode(pem.replaceAll("-----[A-Z ]+-----", "").trim());
    }
}
