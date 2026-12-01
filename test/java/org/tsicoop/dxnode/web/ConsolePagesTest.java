package org.tsicoop.dxnode.web;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The console has no UI tests, so this guards the one thing a page rename or removal breaks: a link to a page that is not there, or a page
 * that is served without the console login filter. It reads the files only; no server runs.
 */
class ConsolePagesTest {

    private static final Path WEB = Paths.get("web");
    /** Pages a signed-out visitor may open. */
    private static final Set<String> PUBLIC = Set.of("index.html", "init.html", "password_reset.html");
    private static final Pattern HREF = Pattern.compile("href=\"([^\"#?:]+\\.html)\"");

    private static Set<Path> pages() throws IOException {
        try (Stream<Path> s = Files.walk(WEB)) {
            return s.filter(p -> p.toString().endsWith(".html")).collect(Collectors.toCollection(TreeSet::new));
        }
    }

    @Test
    void everyLinkToAPage_pointsAtAPageThatExists() throws IOException {
        for (Path page : pages()) {
            Matcher m = HREF.matcher(new String(Files.readAllBytes(page), StandardCharsets.UTF_8));
            while (m.find()) {
                Path target = page.getParent().resolve(m.group(1)).normalize();
                assertTrue(Files.exists(target), page + " links to " + m.group(1) + ", which does not exist");
            }
        }
    }

    @Test
    void everyConsolePage_isBehindTheLoginFilter() throws IOException {
        String xml = new String(Files.readAllBytes(WEB.resolve("WEB-INF/web.xml")), StandardCharsets.UTF_8);
        Matcher m = Pattern.compile("<filter-name>CONSOLE_AUTH_FILTER</filter-name>\\s*<url-pattern>([^<]+)</url-pattern>").matcher(xml);
        Set<String> filtered = new TreeSet<>();
        while (m.find()) filtered.add(m.group(1).trim());
        try (Stream<Path> s = Files.list(WEB)) {
            for (Path p : (Iterable<Path>) s.filter(x -> x.toString().endsWith(".html"))::iterator) {
                String name = p.getFileName().toString();
                if (PUBLIC.contains(name)) continue;
                assertTrue(filtered.contains("/" + name), name + " is not behind CONSOLE_AUTH_FILTER in web.xml");
            }
        }
        for (String pattern : filtered) {
            if (pattern.endsWith(".html")) assertTrue(Files.exists(WEB.resolve(pattern.substring(1))), "web.xml filters " + pattern + ", which does not exist");
        }
    }
}
