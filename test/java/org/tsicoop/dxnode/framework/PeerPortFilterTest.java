package org.tsicoop.dxnode.framework;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.StringReader;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** The HTTPS port serves node-to-node calls only. */
class PeerPortFilterTest {

    private static final Map<String, String> PEER = Map.of("X-DX-P2P-HANDSHAKE", "DX-P2P-PROTOCOL-V1");

    /** True when the filter lets the request through; otherwise it must have answered 404. */
    private static boolean passes(boolean secure, String path, Map<String, String> headers, String body) throws Exception {
        Map<String, Object> attributes = new HashMap<>();
        HttpServletRequest req = (HttpServletRequest) Proxy.newProxyInstance(PeerPortFilterTest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class}, (p, m, a) -> {
                    switch (m.getName()) {
                        case "isSecure": return secure;
                        case "getServletPath": return path;
                        case "getHeader": return headers.get((String) a[0]);
                        case "getReader": return new BufferedReader(new StringReader(body));
                        case "getAttribute": return attributes.get((String) a[0]);
                        case "setAttribute": attributes.put((String) a[0], a[1]); return null;
                        default: return null;
                    }
                });
        int[] status = {0};
        HttpServletResponse res = (HttpServletResponse) Proxy.newProxyInstance(PeerPortFilterTest.class.getClassLoader(),
                new Class<?>[]{HttpServletResponse.class}, (p, m, a) -> {
                    if (m.getName().equals("sendError")) status[0] = (Integer) a[0];
                    return null;
                });
        boolean[] through = {false};
        new PeerPortFilter().doFilter(req, res, (q, s) -> through[0] = true);
        assertEquals(through[0] ? 0 : 404, status[0]);
        return through[0];
    }

    @Test
    void overTlsOnlyPeerFunctionsGetThrough() throws Exception {
        String transfer = "{\"_func\":\"receive_transfer_stream\"}";
        assertTrue(passes(true, "/api/admin/transfers", PEER, transfer));
        assertTrue(passes(true, "/api/admin/contracts", PEER, "{\"_func\":\"receive_contract_invitation\"}"));
        assertFalse(passes(true, "/api/admin/transfers", Map.of(), transfer), "no peer header");
        assertFalse(passes(true, "/api/admin/transfers", PEER, "{\"_func\":\"list_transfers\"}"), "an admin function");
        assertFalse(passes(true, "/api/admin/login", PEER, "{}"));
        assertFalse(passes(true, "/api/client/dx", PEER, "{}"));
        assertFalse(passes(true, "/index.html", Map.of(), ""));
    }

    @Test
    void thePlainPortIsNotTouched() throws Exception {
        assertTrue(passes(false, "/index.html", Map.of(), ""));
        assertTrue(passes(false, "/api/admin/login", Map.of(), "{}"));
    }
}
