/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.tools.cpe;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.Callable;

import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.http.JdkJsonHttpClient;
import org.wildfly.cve.scanner.nvd.CpeMappings;
import org.wildfly.cve.scanner.sbom.SbomReader;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

/**
 * Checks the CPE mapping of the NVD fallback against an SBOM, and updates it when NVD has changed.
 * <p>
 * The mapping is read from the SBOM's point of view: only the entries whose artifact is in the SBOM are checked, unless
 * {@code --all} is used. Each {@code vendor:product} is looked up in the NVD CPE dictionary. A product the dictionary
 * has deprecated in favour of another one is replaced with {@code --update}, comments and order are kept.
 * <p>
 * An artifact of the SBOM that is in no section of the mapping is new: the tool looks for candidate products in the
 * dictionary, and with {@code --update} adds it to the {@code toCheck} section, never to {@code mappings}. Whether a
 * candidate is the artifact, and whether the artifact is versioned like the product, is a decision for a person.
 */
@Command(name = "wildfly-antenna-cpe-mapping", mixinStandardHelpOptions = true, description = "Checks the CPE mapping "
        + "of the NVD fallback against a CycloneDX SBOM and the NVD CPE dictionary, and updates it when a product has "
        + "been deprecated in favour of another one.")
public final class Main implements Callable<Integer> {

    @Parameters(index = "0", paramLabel = "SBOM|DIR|JAR", description = "The CycloneDX JSON SBOM, gzip compressed or "
            + "not, an installation directory containing sbom.cdx.json or sbom.cdx.json.gz, or a bootable JAR "
            + "containing one.")
    private Path input;

    @Option(names = { "-m", "--mapping" }, paramLabel = "FILE", description = "The mapping to check, and to update with "
            + "--update (default: the mapping bundled with the scanner, which cannot be updated).")
    private Path mapping;

    @Option(names = "--update", description = "Updates the mapping file: replaces each product NVD has deprecated in "
            + "favour of another one, and adds each artifact of the SBOM that is in no section to the toCheck section, "
            + "with the candidate products found in the NVD CPE dictionary. Requires --mapping.")
    private boolean update;

    @Option(names = "--all", description = "Checks every product of the mapping, not only those of the artifacts found "
            + "in the SBOM. Slow without an NVD API key.")
    private boolean all;

    @Option(names = "--no-search", description = "Does not look in the NVD CPE dictionary for candidate products of the "
            + "artifacts that are in no section of the mapping.")
    private boolean noSearch;

    @Option(names = "--timeout", paramLabel = "SECONDS", defaultValue = "30", description = "HTTP timeout "
            + "(default: ${DEFAULT-VALUE}).")
    private int timeoutSeconds;

    private static final String NO_CANDIDATE = "no candidate found";

    private PrintStream out = System.out;
    private PrintStream err = System.err;
    private CpeDictionary dictionary;

    public static void main(final String[] args) {
        System.exit(new CommandLine(new Main()).execute(args));
    }

    /**
     * For the tests: the dictionary and the streams to use.
     */
    Main with(final CpeDictionary dictionary, final PrintStream out, final PrintStream err) {
        this.dictionary = dictionary;
        this.out = out;
        this.err = err;
        return this;
    }

    /**
     * @return 0 if the mapping is up to date for the SBOM, 1 if something needs a person (a product to replace or look
     *         at, an artifact new or to check), 2 if the check failed
     */
    @Override
    public Integer call() throws IOException {
        if (update && mapping == null) {
            err.println("--update needs --mapping FILE: the bundled mapping is inside the jar");
            return 2;
        }
        final CpeMappings mappings;
        try {
            mappings = mapping == null ? CpeMappings.bundled() : CpeMappings.load(mapping.toString(), null,
                    ScanLog.NONE);
        } catch (IllegalArgumentException e) {
            err.println(e.getMessage());
            return 2;
        }
        final var sbom = SbomReader.read(input);
        final CpeDictionary dict = dictionary != null ? dictionary : defaultDictionary();

        final var report = MappingChecker.check(mappings, sbom.components(), dict, all, line -> err.println(line));
        out.println("SBOM: " + sbom.components().size() + " components, " + report.mappedInSbom() + " mapped, "
                + report.notMappedInSbom() + " not mapped on purpose, " + report.toCheck().size() + " to check, "
                + report.newArtifacts().size() + " new");
        out.println("Checked " + report.products().size() + " products in the NVD CPE dictionary");

        boolean pending = false;
        for (var product : report.replaceable()) {
            pending = true;
            out.println("DEPRECATED  " + product.product() + " -> " + product.entry().replacement() + "  ("
                    + String.join(", ", product.artifacts()) + ")");
        }
        for (var product : report.unresolved()) {
            pending = true;
            out.println(describe(product));
        }
        for (Map.Entry<String, Map<String, Set<String>>> product : report.mixedVersions().entrySet()) {
            out.println("VERSIONS    " + product.getKey() + " is asked for " + product.getValue().size()
                    + " versions, check that every artifact is versioned like the product:");
            product.getValue().forEach((version, artifacts) -> out.println("              " + version + "  "
                    + String.join(", ", artifacts)));
        }

        final Map<String, String> toAdd = new TreeMap<>();
        final Map<String, String> notSearched = new TreeMap<>();
        int index = 0;
        for (Map.Entry<String, Set<String>> artifact : report.newArtifacts().entrySet()) {
            final String versions = String.join(", ", artifact.getValue());
            if (noSearch) {
                out.println("NEW         " + artifact.getKey() + " " + versions);
                continue;
            }
            err.println("Searching candidates for " + artifact.getKey() + " (" + ++index + "/"
                    + report.newArtifacts().size() + ")");
            try {
                final List<String> candidates = CandidateFinder.find(artifact.getKey(), dict);
                final String row = candidates.isEmpty() ? NO_CANDIDATE : String.join(", ", candidates);
                toAdd.put(artifact.getKey(), row);
                out.println("NEW         " + artifact.getKey() + " " + versions + "  candidates: " + row);
            } catch (LookupException e) {
                notSearched.put(artifact.getKey(), e.getMessage());
                out.println("NEW         " + artifact.getKey() + " " + versions + "  candidates not searched: "
                        + e.getMessage());
            }
        }
        report.toCheck().forEach((artifact, versions) -> out.println("TO CHECK    " + artifact + " "
                + String.join(", ", versions) + "  " + mappings.toCheck().get(artifact)));

        if (update && (!report.replaceable().isEmpty() || !toAdd.isEmpty())) {
            String text = Files.readString(mapping, StandardCharsets.UTF_8);
            int replaced = 0;
            for (var product : report.replaceable()) {
                final var result = MappingText.replaceProduct(text, product.product(), product.entry().replacement());
                text = result.text();
                replaced += result.changed();
            }
            final var added = MappingText.addToCheck(text, toAdd);
            Files.writeString(mapping, added.text(), StandardCharsets.UTF_8);
            out.println("Updated " + mapping + ": " + replaced + " entries replaced, " + added.changed()
                    + " artifacts added to " + CpeMappings.TO_CHECK);
            pending = !report.unresolved().isEmpty();
        } else if (!report.newArtifacts().isEmpty()) {
            pending = true;
        }

        final Map<String, String> toCheckNow = new TreeMap<>();
        report.toCheck().keySet().forEach(artifact -> toCheckNow.put(artifact, mappings.toCheck().get(artifact)));
        if (update) {
            toCheckNow.putAll(toAdd);
        }
        if (!toCheckNow.isEmpty()) {
            pending = true;
            out.println();
            out.println("Check the following artifacts in the " + (update ? "updated " : "") + "mapping, section "
                    + CpeMappings.TO_CHECK + ": " + String.join(", ", toCheckNow.keySet()));
            out.println("For each one, a candidate is a name that looks alike, not a confirmed product: check that the "
                    + "product is the artifact and that the artifact is versioned like the product, then move it to "
                    + CpeMappings.MAPPINGS + " (with the product) or to " + CpeMappings.NOT_MAPPED + " (with the reason).");
        }
        if (!update && !toAdd.isEmpty() && !report.newArtifacts().isEmpty()) {
            out.println("Run with --update --mapping FILE to add the new artifacts to the " + CpeMappings.TO_CHECK
                    + " section.");
        }
        if (!pending) {
            out.println("The mapping is up to date for this SBOM");
        }
        return pending ? 1 : 0;
    }

    private static String describe(final MappingChecker.ProductCheck product) {
        final String artifacts = " (" + String.join(", ", product.artifacts()) + ")";
        return switch (product.entry().status()) {
            case UNKNOWN -> "UNKNOWN     " + product.product() + " is not in the NVD CPE dictionary" + artifacts;
            case DEPRECATED -> "DEPRECATED  " + product.product() + " is deprecated, NVD names no replacement"
                    + artifacts;
            case FAILED -> "NOT CHECKED " + product.product() + ": " + product.entry().message() + artifacts;
            case CURRENT -> "";
        };
    }

    private CpeDictionary defaultDictionary() {
        final String key = System.getenv("NVD_API_KEY");
        final var http = new JdkJsonHttpClient(Duration.ofSeconds(timeoutSeconds), "wildfly-antenna-cpe-mapping");
        final var nvd = new NvdCpeDictionary(http, key);
        if (key == null || key.isBlank()) {
            err.println("No NVD_API_KEY in the environment: one request every " + nvd.intervalMillis() / 1000.0
                    + " s. Export NVD_API_KEY to go faster.");
        }
        return nvd;
    }
}
