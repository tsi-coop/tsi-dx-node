package org.tsicoop.dxnode.api.admin;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.tsicoop.dxnode.framework.Action;
import org.tsicoop.dxnode.framework.InputProcessor;
import org.tsicoop.dxnode.framework.OutputProcessor;
import org.tsicoop.dxnode.framework.PoolDB;
import org.tsicoop.dxnode.registry.RegistryException;
import org.tsicoop.dxnode.runtime.NodeRuntime;
import org.tsicoop.dxnode.runtime.RuntimeHolder;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Map;

/**
 * The partners of this node are the other nodes in the signed registry. There is no partnership handshake, no
 * invitation to become partners, and no way to add or remove a partner here: trust comes from the registry
 * alone (see {@code PartnerSync}). This API only shows that state and lets an administrator ask for an
 * early registry refresh.
 *
 *   list_partners     the partner table, which is a cache of the registry
 *   registry_status   snapshot sequence, validity, environment, the node's own role, last problem, recent refreshes
 *   refresh_registry  fetch the registry now instead of waiting for the next scheduled refresh
 */
public class Partners implements Action {

    @Override
    public void post(HttpServletRequest req, HttpServletResponse res) {
        try {
            JSONObject input = InputProcessor.getInput(req);
            String func = input != null ? (String) input.get("_func") : null;
            if (func == null || func.trim().isEmpty()) {
                OutputProcessor.errorResponse(res, 400, "Bad Request", "Missing protocol function.", req.getRequestURI());
                return;
            }
            switch (func.toLowerCase()) {
                case "list_partners":
                    OutputProcessor.send(res, 200, listPartners());
                    break;
                case "registry_status":
                    OutputProcessor.send(res, 200, registryStatus());
                    break;
                case "refresh_registry": {
                    NodeRuntime rt = RuntimeHolder.require();
                    rt.refreshNow();
                    OutputProcessor.send(res, 200, registryStatus());
                    break;
                }
                default:
                    OutputProcessor.errorResponse(res, 400, "Unknown Function", func, req.getRequestURI());
            }
        } catch (RegistryException e) {
            OutputProcessor.errorResponse(res, 503, "Registry Unavailable", e.getMessage(), req.getRequestURI());
        } catch (Exception e) {
            e.printStackTrace();
            OutputProcessor.errorResponse(res, 500, "Internal Error", e.getMessage(), req.getRequestURI());
        }
    }

    private JSONArray listPartners() throws SQLException {
        JSONArray arr = new JSONArray();
        Connection conn = null; PreparedStatement pstmt = null; ResultSet rs = null; PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement("SELECT partner_id, node_id, name, fqdn, status, created_at, updated_at FROM partners ORDER BY node_id");
            rs = pstmt.executeQuery();
            while (rs.next()) {
                JSONObject p = new JSONObject();
                p.put("partner_id", rs.getString("partner_id"));
                p.put("node_id", rs.getString("node_id"));
                p.put("name", rs.getString("name"));
                p.put("fqdn", rs.getString("fqdn"));
                p.put("status", rs.getString("status"));
                p.put("created_at", rs.getTimestamp("created_at").toString());
                p.put("updated_at", rs.getTimestamp("updated_at").toString());
                arr.add(p);
            }
        } finally { pool.cleanup(rs, pstmt, conn); }
        return arr;
    }

    private JSONObject registryStatus() {
        JSONObject out = new JSONObject();
        NodeRuntime rt;
        try { rt = RuntimeHolder.require(); }
        catch (RegistryException e) { out.put("configured", false); out.put("problem", e.getMessage()); return out; }
        out.put("configured", true);
        for (Map.Entry<String, Object> e : rt.status().entrySet()) out.put(e.getKey(), e.getValue());
        return out;
    }

    @Override public boolean validate(String method, HttpServletRequest req, HttpServletResponse res) { return InputProcessor.validate(req, res); }
    @Override public void get(HttpServletRequest req, HttpServletResponse res) {}
    @Override public void put(HttpServletRequest req, HttpServletResponse res) {}
    @Override public void delete(HttpServletRequest req, HttpServletResponse res) {}
}
