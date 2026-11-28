package org.tsicoop.dxnode.artefact;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Assumptions;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * UT-ART-12, narrowed by the spec author: the shared conformance vectors that the artefact layer covers
 * (signature and JCS, event chain, receipt chain, PCA time window). Every valid bundle that has a CM-issued PCA must
 * produce no failure, and every invalid vector that expects one of the in-scope requirement ids must fail with all
 * of its expected ids. Rights, sharing, lifecycle, relay coverage and the other pack-level vectors are out of scope
 * and are run by the other team at conformance.
 *
 * <p>The vectors come from a checkout of the spec repository: {@code -Dconformance.dir=<path to conformance>}
 * (default {@code ../dpdp-interop-spec/conformance}). With no checkout the test is skipped, which the report shows
 * as NOT-COVERED-YET. Run with {@code -Dconformance.print=true} to print the checkout's commit-independent summary.
 */
class SharedVectorsTest {

    /** The requirement ids this layer decides. */
    static final Set<String> IN_SCOPE = new HashSet<>(Arrays.asList(
            "SIG-001", "SIG-002", "SIG-003", "SIG-004", "PCA-001", "EVT-001", "EVT-002", "STA-001", "RCP-001", "RCP-003"));

    private static final ObjectMapper M = new ObjectMapper();

    private static File vectors() {
        File d = new File(System.getProperty("conformance.dir", "../dpdp-interop-spec/conformance"), "vectors");
        Assumptions.assumeTrue(d.isDirectory(), "no conformance checkout at " + d + " (set -Dconformance.dir)");
        return d;
    }

    private static List<File> json(File dir) {
        File[] f = dir.listFiles((x, n) -> n.endsWith(".json"));
        assertNotNull(f);
        Arrays.sort(f);
        return new ArrayList<>(Arrays.asList(f));
    }

    /** UT-ART-12: valid bundles with a CM-issued PCA verify with no failure. */
    @Test
    void sharedVectors_validBundles_verify() throws Exception {
        List<String> failures = new ArrayList<>(); int run = 0, skipped = 0;
        for (File f : json(new File(vectors(), "valid"))) {
            JsonNode b = M.readTree(f);
            if (!b.hasNonNull("pca_jws")) { skipped++; continue; }   // a fiduciary-issued consent (lawful-basis pack): out of scope
            run++;
            ChainVerifier.Result r = ChainVerifier.verify(b, null);
            if (!r.ok()) failures.add(f.getName() + " " + r.failedIds() + " " + r.findings.stream().filter(x -> !x.ok).findFirst().orElse(null));
        }
        System.out.println("shared vectors, valid: " + run + " run, " + skipped + " out of scope");
        assertTrue(failures.isEmpty(), failures.toString());
        assertTrue(run > 0);
    }

    /** UT-ART-12: each invalid vector that expects an in-scope id fails with every id it expects. */
    @Test
    void sharedVectors_invalidBundles_failAsExpected() throws Exception {
        List<String> failures = new ArrayList<>(); int run = 0, skipped = 0;
        for (File f : json(new File(vectors(), "invalid"))) {
            JsonNode b = M.readTree(f);
            Set<String> expect = new HashSet<>();
            b.path("expect_fail").forEach(x -> expect.add(x.asText()));
            if (!IN_SCOPE.containsAll(expect)) { skipped++; continue; }
            run++;
            ChainVerifier.Result r = ChainVerifier.verify(b, null);
            if (!r.failedIds().containsAll(expect)) failures.add(f.getName() + " expected " + expect + " got " + r.failedIds());
        }
        System.out.println("shared vectors, invalid: " + run + " run, " + skipped + " out of scope");
        assertTrue(failures.isEmpty(), failures.toString());
        assertTrue(run > 0);
    }
}
