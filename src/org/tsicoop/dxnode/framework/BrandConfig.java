package org.tsicoop.dxnode.framework;

import java.util.Locale;

/**
 * White-label name for the console (TSI_DX_NODE_BRAND_NAME). Unset or blank keeps the default, "TSI DX Node".
 *
 * <p>Unlike a fixed-width brand, there is no length limit: the name goes into HTML, so it is escaped, and
 * {@link BrandingFilter} adds a little CSS so a long name wraps and shrinks instead of overflowing. The only
 * refusals are control characters, which have no place in a name and could break a page. A bad value stops the
 * node at start (the filter reads it in {@code init}), as a bad secret would.
 */
public final class BrandConfig {

    public static final String ENV_VAR = "TSI_DX_NODE_BRAND_NAME";
    public static final String DEFAULT_BRAND = "TSI DX Node";

    private final String name;

    private BrandConfig(String name) { this.name = name; }

    /** @param configured the raw setting, or null. */
    public static BrandConfig of(String configured) {
        if (configured == null || configured.trim().isEmpty()) return new BrandConfig(DEFAULT_BRAND);
        String n = configured.trim();
        for (int i = 0; i < n.length(); i++) {
            if (Character.isISOControl(n.charAt(i))) {
                throw new IllegalStateException(ENV_VAR + " must not contain control characters (line breaks, tabs and the like).");
            }
        }
        return new BrandConfig(n);
    }

    private static volatile BrandConfig current;

    /** The configuration from the environment, read once. */
    public static BrandConfig current() {
        BrandConfig c = current;
        if (c == null) { c = of(System.getenv(ENV_VAR)); current = c; }
        return c;
    }

    public String name() { return name; }

    public boolean isCustomized() { return !DEFAULT_BRAND.equals(name); }

    /**
     * Rewrites the product name in a served HTML page: the longest forms first, so "TSI DX Node" is replaced whole
     * and not as "TSI " plus a replaced "DX Node". The capitalised form used in the sidebar and headings gets the
     * capitalised name. Adds the fit-to-width CSS before {@code </head>}.
     */
    public String rewrite(String html) {
        if (!isCustomized()) return html;
        String plain = escape(name), caps = escape(name.toUpperCase(Locale.ROOT));
        String out = html.replace("TSI DX NODE", caps).replace("TSI DX Node", plain).replace("DX Node", plain);
        String css = fitCss();
        int head = out.toLowerCase(Locale.ROOT).indexOf("</head>");
        return head < 0 ? out : out.substring(0, head) + css + out.substring(head);
    }

    /** Longer names wrap, and get a smaller type size so the sidebar and title bars keep their layout. */
    String fitCss() {
        int len = name.codePointCount(0, name.length());
        String size = len <= 14 ? null : len <= 28 ? "1rem" : len <= 60 ? ".8rem" : ".7rem";
        return "<style id=\"brand-fit\">.brand-full span,h1,h2{overflow-wrap:anywhere;word-break:break-word}"
                + (size == null ? "" : ".brand-full span:first-child{white-space:normal;font-size:" + size + ";line-height:1.15}")
                + "</style>";
    }

    static String escape(String s) {
        StringBuilder b = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&': b.append("&amp;"); break;
                case '<': b.append("&lt;"); break;
                case '>': b.append("&gt;"); break;
                case '"': b.append("&quot;"); break;
                case '\'': b.append("&#39;"); break;
                default: b.append(c);
            }
        }
        return b.toString();
    }
}
