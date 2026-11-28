package org.tsicoop.dxnode.framework;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** White-label name: no length limit, escaped into HTML, replaced longest form first. */
class BrandConfigTest {

    private static final String PAGE = "<html><head><title>TSI DX Node - Gateway</title></head><body>"
            + "<span>TSI DX NODE</span><h2>TSI DX Node</h2><h1>DX Node API Tour</h1></body></html>";

    @Test
    void unsetOrBlank_keepsTheDefault_andLeavesThePageAlone() {
        for (String v : new String[]{null, "", "   "}) {
            BrandConfig b = BrandConfig.of(v);
            assertFalse(b.isCustomized());
            assertEquals(PAGE, b.rewrite(PAGE));
        }
    }

    @Test
    void aCustomName_replacesEveryForm_longestFirst() {
        String out = BrandConfig.of("Acme Privacy").rewrite(PAGE);
        assertTrue(out.contains("<title>Acme Privacy - Gateway</title>"));
        assertTrue(out.contains("<span>ACME PRIVACY</span>"), "the capitalised heading form is capitalised");
        assertTrue(out.contains("<h2>Acme Privacy</h2>"));
        assertTrue(out.contains("<h1>Acme Privacy API Tour</h1>"));
        assertFalse(out.contains("TSI"), "no half-replaced 'TSI Acme Privacy'");
    }

    @Test
    void thereIsNoLengthLimit() {
        String longName = "Acme Consent and Data Exchange Services of the Southern Region ".repeat(20).trim();
        assertTrue(longName.length() > 1000);
        BrandConfig b = BrandConfig.of(longName);
        assertEquals(longName, b.name());
        String out = b.rewrite(PAGE);
        assertTrue(out.contains(longName));
        assertTrue(out.contains("font-size:.7rem"), "a long name is shrunk to fit, and wraps");
        assertTrue(BrandConfig.of("Short").fitCss().indexOf("font-size") < 0, "a short name keeps the original size");
    }

    @Test
    void theNameIsEscapedIntoTheHtml() {
        String out = BrandConfig.of("<script>alert(1)</script> & \"Co's\"").rewrite(PAGE);
        assertFalse(out.contains("<script>"));
        assertTrue(out.contains("&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;Co&#39;s&quot;"));
    }

    @Test
    void controlCharactersAreRefused() {
        assertThrows(IllegalStateException.class, () -> BrandConfig.of("Acme\nCorp"));
        assertThrows(IllegalStateException.class, () -> BrandConfig.of("Acme\tCorp"));
    }

    @Test
    void nonLatinNamesWork() {
        String out = BrandConfig.of("टीएसआई डीएक्स").rewrite(PAGE);
        assertTrue(out.contains("<h2>टीएसआई डीएक्स</h2>"));
    }
}
