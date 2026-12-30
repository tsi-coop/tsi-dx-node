package org.tsicoop.dxnode.framework;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;

/**
 * Keeps the node's HTTPS port for node-to-node calls. Partners must be able to reach it, so it serves only the peer
 * functions: no console and no Client API. Those are on the plain HTTP port, behind the operator's own TLS proxy.
 * Mapped to every path, ahead of the other filters. {@link InterceptingFilter} then authenticates the caller.
 */
public class PeerPortFilter implements Filter {

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) request;
        // isSecure: the request arrived over TLS on the node itself. A proxy in front of the HTTP port does not set it.
        if (req.isSecure() && !InterceptingFilter.isPeerCall(req, req.getServletPath().trim())) {
            ((HttpServletResponse) response).sendError(HttpServletResponse.SC_NOT_FOUND, "This port serves node-to-node calls only.");
            return;
        }
        chain.doFilter(request, response);
    }
}
