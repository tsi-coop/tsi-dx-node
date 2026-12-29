package org.tsicoop.dxnode.framework;

import jakarta.servlet.*;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Puts the configured brand name ({@link BrandConfig}) into served HTML pages. The pages hardcode the default name
 * and there is no template layer, so with a custom brand this filter buffers each HTML response, rewrites it and
 * fixes Content-Length. With the default brand it does nothing and does not buffer.
 */
public class BrandingFilter implements Filter {

    @Override
    public void init(FilterConfig filterConfig) {
        BrandConfig.current();   // a bad setting stops the deployment now, not on the first page
    }

    @Override
    public void destroy() {}

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
        BrandConfig brand = BrandConfig.current();
        if (!brand.isCustomized() || !(response instanceof HttpServletResponse)) { chain.doFilter(request, response); return; }

        HttpServletResponse http = (HttpServletResponse) response;
        Buffered wrapper = new Buffered(http);
        chain.doFilter(request, wrapper);
        byte[] bytes = wrapper.bytes();
        String type = http.getContentType();
        if (type == null || !type.toLowerCase(Locale.ROOT).contains("text/html")) {
            if (bytes.length > 0) http.getOutputStream().write(bytes);
            return;
        }
        Charset cs = charsetOf(http.getCharacterEncoding());
        byte[] out = brand.rewrite(new String(bytes, cs)).getBytes(cs);
        http.setContentLength(out.length);
        http.getOutputStream().write(out);
    }

    private static Charset charsetOf(String enc) {
        if (enc == null || enc.trim().isEmpty()) return StandardCharsets.UTF_8;
        try { return Charset.forName(enc); } catch (Exception e) { return StandardCharsets.UTF_8; }
    }

    /** Holds the body in memory so it can be rewritten; status and headers pass through. */
    private static class Buffered extends HttpServletResponseWrapper {
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        private PrintWriter writer;
        private ServletOutputStream stream;

        Buffered(HttpServletResponse r) { super(r); }

        @Override public PrintWriter getWriter() {
            if (stream != null) throw new IllegalStateException("getOutputStream() already called");
            if (writer == null) writer = new PrintWriter(new OutputStreamWriter(buffer, charsetOf(getCharacterEncoding())), true);
            return writer;
        }

        @Override public ServletOutputStream getOutputStream() {
            if (writer != null) throw new IllegalStateException("getWriter() already called");
            if (stream == null) stream = new ServletOutputStream() {
                @Override public boolean isReady() { return true; }
                @Override public void setWriteListener(WriteListener l) {}
                @Override public void write(int b) { buffer.write(b); }
            };
            return stream;
        }

        byte[] bytes() { if (writer != null) writer.flush(); return buffer.toByteArray(); }
    }
}
