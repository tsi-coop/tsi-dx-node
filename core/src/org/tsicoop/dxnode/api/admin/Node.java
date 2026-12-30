package org.tsicoop.dxnode.api.admin;

import org.tsicoop.dxnode.framework.*;
import org.tsicoop.dxnode.artefact.ArtefactException;
import org.tsicoop.dxnode.artefact.ArtefactKeyDb;
import org.tsicoop.dxnode.artefact.ArtefactKeyStore;
import org.tsicoop.dxnode.artefact.Jwk;
import org.tsicoop.dxnode.artefact.Jws;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONObject;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.UUID;

/**
 * Service to manage Node Configuration and Protocol Identity.
 * REVISED: Completely removed 'name' column to align with existing DB schema.
 * Implements adaptive PEM normalization that detects and preserves specific
 * PKCS labels (e.g., RSA PRIVATE KEY) to ensure cryptographic validity.
 *
 * FIX: normalizePemString now normalizes line endings BEFORE label detection.
 * importCertificateAndActivate now uses java.time.Instant for parsing ISO 
 * timestamps with 'Z' suffixes to prevent DateTimeParseException.
 */
public class Node implements Action {

    private static final UUID NODE_CONFIG_SINGLETON_ID = UUID.fromString("00000000-0000-0000-0000-000000000001");

    @Override
    public void post(HttpServletRequest req, HttpServletResponse res) {
        System.err.println("[Node TRACE] Processing POST request: " + req.getRequestURI());
        JSONObject input = null;
        JSONObject output = null;

        try {
            input = InputProcessor.getInput(req);
            String func = (String) input.get("_func");

            if (func == null || func.trim().isEmpty()) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Missing required '_func' attribute.", req.getRequestURI());
                return;
            }

            switch (func.toLowerCase()) {
                case "import_node_certificate":
                    System.err.println("[Node DEBUG] Attempting Identity Activation via File Ingest...");
                    String certRaw = (String) input.get("certificate_pem");
                    String keyRaw  = (String) input.get("private_key_pem");

                    if (certRaw == null || certRaw.isEmpty() || keyRaw == null || keyRaw.isEmpty()) {
                        OutputProcessor.errorResponse(res, 400, "Bad Request", "Missing PEM strings.", req.getRequestURI());
                        return;
                    }

                    // --- ADAPTIVE PEM NORMALIZATION ---
                    String cleanCert = normalizePemString(certRaw, "CERTIFICATE");
                    String cleanKey  = normalizePemString(keyRaw, null);

                    output = importCertificateAndActivate(cleanCert, cleanKey);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, output);
                    break;

                case "generate_transport_key":
                    OutputProcessor.send(res, HttpServletResponse.SC_OK,
                            generateTransportKey(Boolean.TRUE.equals(input.get("replace"))));
                    break;

                case "get_transport_public_key":
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, transportKeyExport());
                    break;

                case "generate_artefact_key":
                    OutputProcessor.send(res, HttpServletResponse.SC_OK,
                            generateArtefactKey((String) input.get("alg"), (String) input.get("kid")));
                    break;

                case "list_artefact_keys":
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, listArtefactKeys());
                    break;

                case "retire_artefact_key": {
                    String kid = requireKid(input);
                    artefactKeys().retire(kid);
                    AuditEvents.record("ARTEFACT_KEY_RETIRED", "INFO", null, "NODE_KEY", null, details("kid", kid));
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, listArtefactKeys());
                    break;
                }

                case "rotate_artefact_key": {
                    String kid = requireKid(input);
                    String alg = (String) input.get("alg");
                    ArtefactKeyStore store = artefactKeys();
                    String oldAlg = null;
                    for (String[] k : store.list()) if (k[0].equals(kid)) oldAlg = k[1];
                    if (oldAlg == null) throw new IllegalArgumentException("Unknown key id: " + kid);
                    String newKid = (String) input.get("new_kid");
                    if (newKid == null || newKid.isEmpty()) newKid = newArtefactKid();
                    checkKidForMode(newKid);
                    store.generate(alg != null ? alg : oldAlg, newKid);   // the new key first, so there is never no signing key
                    store.retire(kid);
                    AuditEvents.record("ARTEFACT_KEY_ROTATED", "INFO", null, "NODE_KEY", null, details("retired_kid", kid, "new_kid", newKid));
                    JSONObject out = listArtefactKeys();
                    out.put("new_kid", newKid);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, out);
                    break;
                }

                case "get_artefact_jwks":
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, jsonNodeToSimple(artefactKeys().publishedJwks()));
                    break;

                case "export_registry_keys": {
                    JSONObject out = new JSONObject();
                    out.put("success", true);
                    out.put("transport_public_key", transportKeyExport().get("transport_public_key"));
                    out.put("artefact_jwks", jsonNodeToSimple(artefactKeys().publishedJwks()));
                    out.put("note", "Give these two values to the registry operator for this node's entry (transport_public_key, artefact_jwks).");
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, out);
                    break;
                }

                case "get_node_status":
                    output = getNodeStatus();
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, output);
                    break;

                case "get_node_config":
                    output = getNodeConfig();
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, output);
                    break;

                case "upsert_node_config":
                    output = upsertNodeConfig(
                        (String) input.get("node_id"),
                        (String) input.get("fqdn"),
                        (int)(long) input.get("network_port"),
                        (String) input.get("storage_active_path"),
                        (String) input.get("storage_archive_path"),
                        (String) input.get("logging_level"),
                        org.tsicoop.dxnode.protocol.Protocol.require().parseRole((String) input.get("node_role"))
                    );
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, output);
                    break;

                default:
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Unknown '_func': " + func, req.getRequestURI());
                    break;
            }
        } catch (IllegalArgumentException e) {
            System.err.println("[Node ERROR] Validation Failure: " + e.getMessage());
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", e.getMessage(), req.getRequestURI());
        } catch (Exception e) {
            System.err.println("[Node ERROR] System Exception: " + e.getMessage());
            e.printStackTrace();
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "Internal Error", e.getMessage(), req.getRequestURI());
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // C11: the node's keys. The transport key is EC P-256 (peer-message signing and, with TLS, the certificate key); it
    // is published in the registry as transport_public_key. Artefact keys (EdDSA or ES256) are published as
    // artefact_jwks. Neither private key is ever returned.
    // ---------------------------------------------------------------------------------------------------------------

    private static ArtefactKeyStore artefactKeys() throws ArtefactException {
        return new ArtefactKeyStore(new ArtefactKeyDb());
    }

    /** "test" or "production" when the node has a registry configured, otherwise null (nothing to enforce against). */
    private static String nodeMode() {
        try { return org.tsicoop.dxnode.runtime.RuntimeHolder.require().client().mode()
                == org.tsicoop.dxnode.registry.RegistryClient.Mode.TEST ? "test" : "production"; }
        catch (Exception e) { return null; }
    }

    /** D9: in test mode an artefact key id starts with "test-"; in production it must not. */
    private static void checkKidForMode(String kid) {
        String mode = nodeMode();
        boolean synthetic = kid.startsWith(org.tsicoop.dxnode.registry.SnapshotVerifier.TEST_KEY_PREFIX);
        if ("test".equals(mode) && !synthetic)
            throw new IllegalArgumentException("In test mode an artefact key id must start with 'test-' (the registry refuses a test snapshot with real key ids).");
        if ("production".equals(mode) && synthetic)
            throw new IllegalArgumentException("A key id starting with 'test-' is a synthetic key and is not allowed in production.");
    }

    private static String newArtefactKid() {
        String prefix = "test".equals(nodeMode()) ? org.tsicoop.dxnode.registry.SnapshotVerifier.TEST_KEY_PREFIX : "";
        return prefix + "art-" + java.time.LocalDate.now(java.time.ZoneOffset.UTC) + "-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private static String requireKid(JSONObject input) {
        String kid = (String) input.get("kid");
        if (kid == null || kid.trim().isEmpty()) throw new IllegalArgumentException("kid required.");
        return kid;
    }

    private static JSONObject details(Object... kv) {
        JSONObject d = new JSONObject();
        for (int i = 0; i + 1 < kv.length; i += 2) d.put(kv[i], kv[i + 1]);
        return d;
    }

    private static JSONObject jsonNodeToSimple(com.fasterxml.jackson.databind.JsonNode n) throws Exception {
        return (JSONObject) new org.json.simple.parser.JSONParser().parse(n.toString());
    }

    private JSONObject generateArtefactKey(String alg, String kid) throws Exception {
        String a = alg == null || alg.isEmpty() ? Jws.EDDSA : alg;
        String id = kid == null || kid.isEmpty() ? newArtefactKid() : kid;
        if (!id.matches("^[A-Za-z0-9._:-]{1,128}$")) throw new IllegalArgumentException("kid must be 1 to 128 letters, digits or . _ : - .");
        checkKidForMode(id);
        try {
            artefactKeys().generate(a, id);
        } catch (ArtefactException e) {
            throw new IllegalArgumentException(e.getMessage());
        }
        AuditEvents.record("ARTEFACT_KEY_GENERATED", "INFO", null, "NODE_KEY", null, details("kid", id, "alg", a));
        JSONObject out = listArtefactKeys();
        out.put("kid", id);
        return out;
    }

    private JSONObject listArtefactKeys() throws Exception {
        org.json.simple.JSONArray arr = new org.json.simple.JSONArray();
        for (String[] k : artefactKeys().list()) arr.add(details("kid", k[0], "alg", k[1], "status", k[2]));
        JSONObject out = new JSONObject();
        out.put("success", true);
        out.put("keys", arr);
        return out;
    }

    /** Makes a new EC P-256 transport key with a self-signed certificate and makes it the active identity. */
    private JSONObject generateTransportKey(boolean replace) throws Exception {
        String fqdn = null; boolean hasActive;
        Connection conn = null; PreparedStatement ps = null; ResultSet rs = null; PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement("SELECT fqdn, (SELECT COUNT(*) FROM node_certificates WHERE node_config_id = ? AND is_active) AS active " +
                                       "FROM node_config WHERE config_id = ?");
            ps.setObject(1, NODE_CONFIG_SINGLETON_ID); ps.setObject(2, NODE_CONFIG_SINGLETON_ID);
            rs = ps.executeQuery();
            if (!rs.next()) throw new IllegalArgumentException("The node is not configured yet.");
            fqdn = rs.getString(1); hasActive = rs.getLong(2) > 0;
        } finally { pool.cleanup(rs, ps, conn); }
        if (fqdn == null || fqdn.trim().isEmpty()) throw new IllegalArgumentException("Set the node's FQDN first: it is the certificate's common name.");
        if (hasActive && !replace) throw new IllegalArgumentException(
            "The node already has an active transport key. Replacing it changes the node's identity: the registry entry must be updated " +
            "with the new transport_public_key, or partners will refuse this node. Send replace=true to go ahead.");

        JSONObject made = PKIUtil.generateSelfSignedEc(fqdn, "TSI DX Node", 730);
        importCertificateAndActivate((String) made.get("certificate_pem"), (String) made.get("private_key_pem"));
        AuditEvents.record("TRANSPORT_KEY_GENERATED", "INFO", null, "NODE_KEY", null, details("replaced", hasActive));
        JSONObject out = transportKeyExport();
        out.put("message", "EC P-256 transport key generated and activated. Publish transport_public_key in the registry entry for this node.");
        return out;
    }

    /** The active transport key as the JWK the registry entry carries. */
    private JSONObject transportKeyExport() throws Exception {
        String certPem = null;
        Connection conn = null; PreparedStatement ps = null; ResultSet rs = null; PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement("SELECT certificate_pem FROM node_certificates WHERE node_config_id = ? AND is_active ORDER BY created_at DESC LIMIT 1");
            ps.setObject(1, NODE_CONFIG_SINGLETON_ID);
            rs = ps.executeQuery();
            if (rs.next()) certPem = rs.getString(1);
        } finally { pool.cleanup(rs, ps, conn); }
        if (certPem == null) throw new IllegalArgumentException("The node has no active transport key. Generate one first.");
        java.security.PublicKey pub = PKIUtil.parseCertificatePem(certPem).getPublicKey();
        com.fasterxml.jackson.databind.node.ObjectNode jwk;
        try {
            jwk = Jwk.toJwk(pub, "transport");
        } catch (ArtefactException e) {
            throw new IllegalArgumentException("The active transport key is not an EC P-256 key (" + pub.getAlgorithm() + "). Generate a new one.");
        }
        if (!"EC".equals(jwk.path("kty").asText())) throw new IllegalArgumentException("The active transport key is not an EC P-256 key.");
        jwk.remove("kid");
        JSONObject out = new JSONObject();
        out.put("success", true);
        out.put("transport_public_key", jsonNodeToSimple(jwk));
        return out;
    }

    /**
     * Normalizes a PEM string with strict line wrapping and auto-detection of headers.
     */
    private String normalizePemString(String input, String defaultType) {
        if (input == null) return null;

        String s = input.trim()
                        .replaceAll("\r\n", "\n")
                        .replaceAll("\r", "\n");

        String label = null;

        if (s.contains("BEGIN RSA PRIVATE KEY")) {
            label = "RSA PRIVATE KEY";
        } else if (s.contains("BEGIN EC PRIVATE KEY")) {
            label = "EC PRIVATE KEY";
        } else if (s.contains("BEGIN PRIVATE KEY")) {
            label = "PRIVATE KEY";
        } else if (s.contains("BEGIN CERTIFICATE")) {
            label = "CERTIFICATE";
        }

        if (label == null) {
            if (defaultType == null) {
                throw new IllegalArgumentException("PEM input has no recognizable header.");
            }
            label = defaultType;
        }

        String beginMarker = "-----BEGIN " + label + "-----";
        String endMarker   = "-----END "   + label + "-----";

        String base64 = s.replaceAll("-----BEGIN [^-]+-----", "")
                         .replaceAll("-----END [^-]+-----", "")
                         .replaceAll("\\s+", "");

        StringBuilder sb = new StringBuilder(beginMarker).append("\n");
        for (int i = 0; i < base64.length(); i++) {
            sb.append(base64.charAt(i));
            if ((i + 1) % 64 == 0) sb.append("\n");
        }
        if (base64.length() % 64 != 0) sb.append("\n");
        sb.append(endMarker);

        return sb.toString();
    }

    private JSONObject importCertificateAndActivate(String certificatePem, String privateKeyPem) throws Exception {
        System.err.println("[Node DEBUG] Calling PKIUtil validation...");

        String effectiveKey = privateKeyPem;
        if (!PKIUtil.isCertificatePrivateKeyMatch(certificatePem, effectiveKey)) {
            System.err.println("[Node DEBUG] Initial key validation failed. Attempting PKCS#1 re-wrap...");
            effectiveKey = normalizePemString(privateKeyPem, "RSA PRIVATE KEY");
            if (!PKIUtil.isCertificatePrivateKeyMatch(certificatePem, effectiveKey)) {
                throw new IllegalArgumentException("Certificate and private key do not match.");
            }
        }

        JSONObject certDetails  = PKIUtil.getCertificateDetails(certificatePem);
        String    fqdnFromCert  = (String) certDetails.get("common_name");
        
        // FIX: Use Instant.parse to handle 'Z' suffix in timestamps like '2027-04-22T11:49:03Z'
        Timestamp expiresAt     = Timestamp.from(Instant.parse((String) certDetails.get("expires_at_iso")));
        Timestamp issuedAt      = Timestamp.from(Instant.parse((String) certDetails.get("issued_at_iso")));

        Connection        conn            = null;
        PreparedStatement pstmtUpdateOld  = null;
        PreparedStatement pstmtUpdateFqdn = null;
        PoolDB            pool            = new PoolDB();

        try {
            conn = pool.getConnection();
            conn.setAutoCommit(false);

            pstmtUpdateOld = conn.prepareStatement(
                "UPDATE node_certificates SET is_active = FALSE, updated_at = NOW() WHERE node_config_id = ? AND is_active = TRUE");
            pstmtUpdateOld.setObject(1, NODE_CONFIG_SINGLETON_ID);
            pstmtUpdateOld.executeUpdate();

            saveCertificateToDb(NODE_CONFIG_SINGLETON_ID, certificatePem, effectiveKey, true, issuedAt, expiresAt);

            pstmtUpdateFqdn = conn.prepareStatement(
                "UPDATE node_config SET fqdn = ?, updated_at = NOW() WHERE config_id = ?");
            pstmtUpdateFqdn.setString(1, fqdnFromCert);
            pstmtUpdateFqdn.setObject(2, NODE_CONFIG_SINGLETON_ID);
            pstmtUpdateFqdn.executeUpdate();

            conn.commit();
            if (org.tsicoop.dxnode.framework.PeerTls.required()) org.tsicoop.dxnode.framework.PeerTls.reloadIdentity();
            System.err.println("[Node DEBUG] Identity activation successful for " + fqdnFromCert);
            return new JSONObject() {{ put("success", true); put("message", "Identity activated for: " + fqdnFromCert); }};
        } catch (SQLException e) {
            if (conn != null) conn.rollback();
            throw e;
        } finally {
            if (pstmtUpdateFqdn != null) pstmtUpdateFqdn.close();
            pool.cleanup(null, pstmtUpdateOld, conn);
        }
    }

    private void saveCertificateToDb(UUID nodeConfigId, String certificatePem, String privateKeyPem,
                                     boolean isActive, Timestamp issuedAt, Timestamp expiresAt) throws SQLException {
        Connection conn = null; PreparedStatement pstmt = null; PoolDB pool = new PoolDB();
        String sql = "INSERT INTO node_certificates (node_config_id, certificate_pem, private_key_pem, is_active, issued_at, expires_at) "
                   + "VALUES (?, ?, ?, ?, ?, ?)";
        try {
            conn  = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, nodeConfigId);
            pstmt.setString(2, certificatePem);
            pstmt.setString(3, privateKeyPem);
            pstmt.setBoolean(4, isActive);
            pstmt.setTimestamp(5, issuedAt);
            pstmt.setTimestamp(6, expiresAt);
            pstmt.executeUpdate();
        } finally { pool.cleanup(null, pstmt, conn); }
    }

    private JSONObject getNodeStatus() throws SQLException {
        JSONObject status = new JSONObject();
        Connection conn = null; PreparedStatement pstmt = null; ResultSet rs = null; PoolDB pool = new PoolDB();
        try {
            conn  = pool.getConnection();
            pstmt = conn.prepareStatement("SELECT node_id, fqdn FROM node_config WHERE config_id = ?");
            pstmt.setObject(1, NODE_CONFIG_SINGLETON_ID);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                status.put("node_id", rs.getString("node_id"));
                status.put("fqdn",    rs.getString("fqdn"));
                status.put("status",  "Online");
            }
        } finally { pool.cleanup(rs, pstmt, conn); }
        return new JSONObject() {{ put("success", true); put("data", status); }};
    }

    private JSONObject getNodeConfig() throws SQLException {
        JSONObject config = new JSONObject();
        Connection conn = null; PreparedStatement pstmt = null; ResultSet rs = null; PoolDB pool = new PoolDB();
        try {
            conn  = pool.getConnection();
            pstmt = conn.prepareStatement(
                "SELECT node_id, fqdn, network_port, storage_active_path, storage_archive_path, logging_level, node_role "
                + "FROM node_config WHERE config_id = ?");
            pstmt.setObject(1, NODE_CONFIG_SINGLETON_ID);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                config.put("node_id",               rs.getString("node_id"));
                config.put("fqdn",                  rs.getString("fqdn"));
                config.put("network_port",           rs.getInt("network_port"));
                config.put("storage_active_path",    rs.getString("storage_active_path"));
                config.put("storage_archive_path",   rs.getString("storage_archive_path"));
                config.put("logging_level",          rs.getString("logging_level"));
                config.put("node_role",              rs.getString("node_role"));
                config.put("no_data_contracts_note",
                        org.tsicoop.dxnode.protocol.Protocol.require().noDataContractsNote(rs.getString("node_role")));
            }
        } finally { pool.cleanup(rs, pstmt, conn); }
        return new JSONObject() {{ put("success", true); put("data", config); }};
    }

    private JSONObject upsertNodeConfig(String nodeId, String fqdn, int networkPort,
                                        String activePath, String archivePath, String logLevel, String nodeRole) throws SQLException {
        Connection conn = null; PreparedStatement pstmt = null; PoolDB pool = new PoolDB();
        String sql = "INSERT INTO node_config (config_id, node_id, fqdn, network_port, storage_active_path, storage_archive_path, logging_level, node_role, protocol) "
                   + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                   + "ON CONFLICT (config_id) DO UPDATE SET "
                   + "node_id = EXCLUDED.node_id, fqdn = EXCLUDED.fqdn, network_port = EXCLUDED.network_port, "
                   + "storage_active_path = EXCLUDED.storage_active_path, storage_archive_path = EXCLUDED.storage_archive_path, "
                   + "logging_level = EXCLUDED.logging_level, updated_at = NOW()";
        try {
            conn  = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, NODE_CONFIG_SINGLETON_ID);
            pstmt.setString(2, nodeId);   pstmt.setString(3, fqdn);        pstmt.setInt(4, networkPort);
            pstmt.setString(5, activePath); pstmt.setString(6, archivePath); pstmt.setString(7, logLevel);
            pstmt.setString(8, nodeRole);   // not in the UPDATE list below: the role never changes, and the database trigger enforces it
            pstmt.setString(9, org.tsicoop.dxnode.protocol.Protocol.require().id());   // nor the protocol
            pstmt.executeUpdate();
        } finally { pool.cleanup(null, pstmt, conn); }
        return new JSONObject() {{ put("success", true); put("message", "Node configuration synchronized."); }};
    }

    @Override public boolean validate(String method, HttpServletRequest req, HttpServletResponse res) { return true; }
    @Override public void get(HttpServletRequest req, HttpServletResponse res) {}
    @Override public void put(HttpServletRequest req, HttpServletResponse res) {}
    @Override public void delete(HttpServletRequest req, HttpServletResponse res) {}
}