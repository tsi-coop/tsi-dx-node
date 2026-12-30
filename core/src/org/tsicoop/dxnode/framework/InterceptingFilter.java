package org.tsicoop.dxnode.framework;

import jakarta.servlet.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.util.*;

/**
 * Global request filter for the TSI DX Node.
 * Handles CORS, character encoding, and protocol-level authorization bypass.
 */
public class InterceptingFilter implements Filter {

    /** Request attribute: the node clock (milliseconds) when the request arrived. Read by the Client API for time budgets. */
    public static final String ATTR_RECEIVED_MS = "dx.received_ms";

    private static final String URL_DELIMITER = "/";
    private static final String ADMIN_URI = "admin";
    private static final String CLIENT_URI = "client";
    
    // Must match the token defined in DataContract.java
    private static final String P2P_HANDSHAKE_TOKEN = "DX-P2P-PROTOCOL-V1";

    /**
     * The P2P handshake header only ever bypasses admin JWT authentication for the
     * inbound peer-to-peer functions below, on the route that serves each one.
     * Every other admin function (users, apps/API keys, settings, node config,
     * initiating contracts or transfers, ...) always requires an admin JWT, even
     * if the header is present. Keep in sync with the functions Partners,
     * DataContract, TransferEngine and SyncEngine send to peers.
     */
    private static final Map<String, Set<String>> P2P_ALLOWED_FUNCS = new HashMap<>();
    static {
        P2P_ALLOWED_FUNCS.put("/api/admin/contracts", new HashSet<>(Arrays.asList(
                "receive_contract_invitation", "confirm_invitation", "decline_invitation",
                "notify_participant_suspended", "notify_contract_suspended", "receive_contract_update")));
        P2P_ALLOWED_FUNCS.put("/api/admin/transfers", new HashSet<>(Arrays.asList(
                "receive_transfer_stream", "receive_sync_request")));
    }

    @Override
    public void destroy() {
        // Resources cleanup
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) request;
        HttpServletResponse res = (HttpServletResponse) response;
        // When the request arrived, before authentication and parsing. A time budget (C9) counts from here, so the node's own
        // processing (an API key check can take a good fraction of a second) is not given back to the caller.
        req.setAttribute(ATTR_RECEIVED_MS, NodeClock.millis());
        String method = req.getMethod();
        String servletPath = req.getServletPath();
        String classname = null;
        Properties apiRegistry = null;
        boolean validheader = true;

        // Standard Response Headers
        res.setCharacterEncoding("UTF-8");
        res.setContentType("application/json");

        apiRegistry = SystemConfig.getProcessorConfig();

        if (apiRegistry.containsKey(servletPath.trim())) {
            StringTokenizer strTok = new StringTokenizer(servletPath, URL_DELIMITER);
            strTok.nextToken(); // skip api keyword
            String uriIdentifier = strTok.nextToken();
            
            if (!(uriIdentifier.equalsIgnoreCase(ADMIN_URI) || uriIdentifier.equalsIgnoreCase(CLIENT_URI))){
                res.sendError(400);
                return;
            }

             try {
                 // AUTHENTICATION GATEKEEPER
                 if(servletPath.contains("api/admin")
                         && !servletPath.contains("api/admin/login")
                         && !servletPath.contains("api/admin/passwordreset")
                         && !servletPath.contains("api/admin/register")) {
                     
                     // 1. P2P PROTOCOL BYPASS
                     // If the request comes from a trusted partner node using the handshake token,
                     // we bypass the requirement for an administrative user JWT.
                     if (isPeerCall(req, servletPath.trim())) {
                         if (!org.tsicoop.dxnode.protocol.Protocol.installed()) {   // NODE-005
                             res.sendError(HttpServletResponse.SC_FORBIDDEN, "No protocol is installed on this node.");
                             return;
                         }
                         // The header only routes the call; the peer is authenticated by its signature.
                         String reason = PeerAuth.verify(req, peerFunction(req), peerBody(req));
                         // With no registry to judge by, answer 503: a sender retries that, but treats 401 and 403 as final.
                        if (reason == null) {
                            try {
                                org.tsicoop.dxnode.runtime.Gates.ready();
                            } catch (org.tsicoop.dxnode.registry.RegistryException notReady) {
                                res.sendError(HttpServletResponse.SC_SERVICE_UNAVAILABLE, notReady.getMessage());
                                return;
                            }
                        }
                        // In production the signer must also be the one at the other end of the TLS connection.
                         if (reason == null) reason = PeerTls.checkCaller(req, (String) req.getAttribute(PeerAuth.ATTR_PEER));
                         if (reason != null) {
                             res.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Unauthorized - " + reason);
                             return;
                         }
                         // Role lock, enforcement point 4 (receive): independent of the caller's own check, and judged
                         // from the registry's role for the verified signer.
                         try {
                             org.tsicoop.dxnode.runtime.Gates.onReceive((String) req.getAttribute(PeerAuth.ATTR_PEER));
                         } catch (org.tsicoop.dxnode.role.RoleException | org.tsicoop.dxnode.registry.RegistryException refused) {
                             res.sendError(HttpServletResponse.SC_FORBIDDEN, refused.getMessage());
                             return;
                         }
                         validheader = true;
                     } else {
                         // 2. Standard Admin JWT validation
                         validheader = InputProcessor.processAdminHeader(req, res);
                     }
                 } else if(servletPath.contains("api/client")) {
                     validheader = true;
                 }

                 if(!validheader) {
                     // If validation failed and InputProcessor hasn't already sent an error
                     if (!res.isCommitted()) {
                        res.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Unauthorized - Protocol identity rejected.");
                     }
                 } else {
                     // REQUEST EXECUTION
                     InputProcessor.processInput(req, res);
                     classname = apiRegistry.getProperty(servletPath.trim());
                     
                     if (classname == null || method == null) {
                         res.sendError(400);
                         return;
                     }

                     // Instantiate the Action class (e.g., DataContract)
                     Action action = ((Action) Class.forName(classname).getConstructor().newInstance());
                     
                     // Action-level validation (checks params, schema, and re-verifies P2P token)
                     if (action.validate(method, req, res)) {
                         if (method.equalsIgnoreCase("GET")) {
                             action.get(req, res);
                         } else if (method.equalsIgnoreCase("POST")) {
                             action.post(req, res);
                         } else if (method.equalsIgnoreCase("PUT")) {
                             action.put(req, res);
                         } else if (method.equalsIgnoreCase("DELETE")) {
                             action.delete(req, res);
                         } else {
                             res.sendError(400);
                         }
                     }
                 }
            } catch (Exception e) {
                e.printStackTrace();
                if (!res.isCommitted()) res.sendError(500, "Internal Filter Error: " + e.getMessage());
            }
        }
    }

    /**
     * True only if the request carries the peer header and every function selector on the request (the X-DX-FUNCTION header,
     * which some actions prefer, and the body _func) names an inbound P2P function
     * allowed on this route. Both are checked because actions differ in which one
     * they honour, so a mismatch must not let an admin function ride a peer header.
     */
    static boolean isPeerCall(HttpServletRequest req, String path) {
        if (!P2P_HANDSHAKE_TOKEN.equals(req.getHeader("X-DX-P2P-HANDSHAKE"))) return false;
        Set<String> allowed = P2P_ALLOWED_FUNCS.get(path);
        if (allowed == null) return false;

        String headerFunc = req.getHeader("X-DX-FUNCTION");
        String bodyFunc = null;
        InputProcessor.processInput(req, null); // idempotent; body is re-read via request attribute
        try {
            org.json.simple.JSONObject input = InputProcessor.getInput(req);
            if (input != null && input.get("_func") instanceof String) bodyFunc = (String) input.get("_func");
        } catch (Exception ignored) {
        }

        if (headerFunc == null && bodyFunc == null) return false;
        if (headerFunc != null && !allowed.contains(headerFunc.trim().toLowerCase())) return false;
        if (bodyFunc != null && !allowed.contains(bodyFunc.trim().toLowerCase())) return false;
        return true;
    }

    /** The function a peer request names: body _func, else the X-DX-FUNCTION header. */
    private String peerFunction(HttpServletRequest req) {
        try {
            org.json.simple.JSONObject input = InputProcessor.getInput(req);
            if (input != null && input.get("_func") instanceof String) return ((String) input.get("_func")).trim();
        } catch (Exception ignored) {
        }
        String h = req.getHeader("X-DX-FUNCTION");
        return h == null ? "" : h.trim();
    }

    private String peerBody(HttpServletRequest req) {
        Object raw = req.getAttribute(InputProcessor.REQUEST_DATA);
        return raw == null ? "" : raw.toString();
    }

    @Override
    public void init(FilterConfig filterConfig) throws ServletException {
        SystemConfig.loadProcessors(filterConfig.getServletContext());
        SystemConfig.loadAppConfig(filterConfig.getServletContext());
        JSONSchemaValidator.createInstance(filterConfig.getServletContext());
        if (org.tsicoop.dxnode.protocol.Protocol.installed()) {
            try {
                org.tsicoop.dxnode.protocol.StoredProtocol.verify();
            } catch (IllegalStateException mismatch) {
                throw new ServletException(mismatch.getMessage(), mismatch);   // the node does not start (NODE-021)
            } catch (Exception unreachable) {
                // checked again before the runtime starts; until then every peer call is refused
                System.err.println("[Protocol] Could not check the stored protocol yet: " + unreachable.getMessage());
            }
        }
        System.out.println("TSI DX Node Intercepting Filter Initialized");
    }
}