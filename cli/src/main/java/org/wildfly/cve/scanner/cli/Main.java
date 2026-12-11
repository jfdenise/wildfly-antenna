/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.cli;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.Callable;

import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.engine.CveScanner;
import org.wildfly.cve.scanner.engine.ScanOptions;
import org.wildfly.cve.scanner.engine.ScanResult;
import org.wildfly.cve.scanner.report.FindingsTable;
import org.wildfly.cve.scanner.sbom.CpeScope;
import org.wildfly.cve.scanner.sbom.SbomLocator;
import org.wildfly.cve.scanner.suppression.SuppressionsSource;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

/**
 * Command line entry point: scans a CycloneDX SBOM and writes it enriched with the vulnerabilities found.
 */
@Command(name = "wildfly-cve-scanner", mixinStandardHelpOptions = true, versionProvider = Main.Version.class,
        description = "Scans a CycloneDX SBOM (compressed or not), the SBOM of an installation or the SBOM embedded in a bootable JAR "
                + "against Red Hat CSAF VEX data and OSV.dev, and writes the SBOM enriched with the vulnerabilities found.")
public final class Main implements Callable<Integer> {

    @Parameters(index = "0", paramLabel = "SBOM|DIR|JAR",
            description = "The CycloneDX JSON SBOM to scan, gzip compressed or not, an installation directory "
                    + "containing sbom.cdx.json or sbom.cdx.json.gz, or a bootable JAR containing "
                    + "META-INF/sbom/sbom.cdx.json or sbom.cdx.json.gz.")
    private Path input;

    @Option(names = { "-o", "--output" }, paramLabel = "FILE",
            description = "The enriched SBOM to write (default: <name>.enriched.cdx.json next to the SBOM file or "
                    + "bootable JAR, or in the current directory when scanning an installation directory).")
    private Path output;

    @Option(names = "--cpe", paramLabel = "CPE",
            description = "The CPE of the product, replacing the ones declared in the SBOM, "
                    + "e.g. cpe:/a:redhat:jboss_enterprise_application_platform:8.1")
    private String cpe;

    @Option(names = "--cpe-scope", paramLabel = "SCOPE", defaultValue = "redhat-built",
            description = "Which components are checked against Red Hat data using the product CPE: redhat-built "
                    + "(default; the components with a .redhat-NNNNN version or their own Red Hat CPE, the others are "
                    + "checked against OSV.dev only) or all.")
    private String cpeScope;

    @Option(names = "--suppressions", paramLabel = "FILE|URL", defaultValue = SuppressionsSource.WILDFLY_DEFAULT,
            description = "The suppressions YAML file or https URL listing the CVEs triaged as not affecting WildFly "
                    + "(default: ${DEFAULT-VALUE}, the file of wildfly-security/wildfly-sca-scanner). Applied only when "
                    + "the SBOM contains no Red Hat built component, never to a JBoss EAP SBOM, in which case nothing "
                    + "is fetched. Rules past their 'until' date are ignored.")
    private String suppressions;

    @Option(names = "--no-suppressions", description = "Report every vulnerability, do not apply any suppression.")
    private boolean noSuppressions;

    @Option(names = "--no-exploit-data", description = "Do not look the vulnerabilities up in the CISA Known "
            + "Exploited Vulnerabilities catalog and FIRST EPSS (the default is to add whether a CVE is known to be "
            + "exploited and its probability of exploitation).")
    private boolean noExploitData;

    @Option(names = "--nvd-fallback", description = "For the components OSV.dev reports nothing for, whose Maven "
            + "artifact is in the CPE mappings, also ask NVD for the CVEs of their CPE and version. Such findings are "
            + "marked as lower confidence. Without an NVD API key (environment variable NVD_API_KEY) NVD allows 5 "
            + "requests per 30 seconds, so the first scan can take minutes; the answers are then cached.")
    private boolean nvdFallback;

    @Option(names = "--cpe-mappings", paramLabel = "FILE|URL", description = "The YAML file or https URL mapping Maven "
            + "artifacts to NVD CPEs, used by --nvd-fallback (default: the mappings bundled with the scanner).")
    private String cpeMappings;

    @Option(names = "--cache-dir", paramLabel = "DIR", description = "Where the answers of the services are cached "
            + "(default: ${DEFAULT-VALUE}).", defaultValue = "${sys:user.home}/.wildfly-cve-scanner-cache")
    private Path cacheDir;

    @Option(names = "--no-cache", description = "Do not cache the answers of the services.")
    private boolean noCache;

    @Option(names = "--workers", paramLabel = "N", defaultValue = "20",
            description = "Number of concurrent requests (default: ${DEFAULT-VALUE}).")
    private int workers;

    @Option(names = "--timeout", paramLabel = "SECONDS", defaultValue = "30",
            description = "Timeout of a request (default: ${DEFAULT-VALUE}).")
    private int timeoutSeconds;

    @Option(names = "--width", paramLabel = "COLUMNS", description = "Maximum width of the findings table, long names "
            + "and versions are shortened to fit (default: ${DEFAULT-VALUE}).", defaultValue = "120")
    private int width;

    @Option(names = { "-v", "--verbose" }, description = "Print the progress of the scan.")
    private boolean verbose;

    public static void main(final String[] args) {
        System.exit(new CommandLine(new Main()).execute(args));
    }

    @Override
    public Integer call() throws IOException {
        final CpeScope scope;
        try {
            scope = CpeScope.parse(cpeScope);
        } catch (IllegalArgumentException e) {
            System.err.println("Error: " + e.getMessage());
            return 2;
        }
        final Path target;
        try {
            target = output != null ? output : defaultOutput(input);
        } catch (IllegalArgumentException e) {
            System.err.println("Error: " + e.getMessage());
            return 1;
        }
        final ScanOptions options = ScanOptions.builder()
                .cacheDirectory(noCache ? null : cacheDir)
                .workers(workers)
                .timeout(Duration.ofSeconds(timeoutSeconds))
                .cpeScope(scope)
                .cpeOverride(cpe)
                .suppressions(noSuppressions ? null : suppressions)
                .exploitData(!noExploitData)
                .nvdFallback(nvdFallback)
                .cpeMappings(cpeMappings)
                .nvdApiKey(System.getenv("NVD_API_KEY"))
                .log(new ConsoleLog(System.err, verbose))
                .build();
        final ScanResult result;
        try {
            result = CveScanner.create(options).scan(input, target);
        } catch (IllegalArgumentException e) {
            System.err.println("Error: " + e.getMessage());
            return 1;
        }
        System.err.println("Scanned " + result.totalComponents() + " components: " + result.vulnerabilities().size()
                + " vulnerabilities affecting " + result.affectedComponents().size() + " components");
        System.err.println("Enriched SBOM written to " + target);
        FindingsTable.lines(result, width).forEach(System.out::println);
        return 0;
    }

    static Path defaultOutput(final Path input) {
        final Path sbom = SbomLocator.locate(input);
        String name = sbom.getFileName().toString();
        final String enriched;
        if (SbomLocator.isArchive(sbom)) {
            // The SBOM is inside the bootable JAR: write it next to it, named after the JAR
            final int dot = name.lastIndexOf('.');
            enriched = (dot <= 0 ? name : name.substring(0, dot)) + ".enriched.cdx.json";
        } else {
            if (name.endsWith(".gz")) {
                name = name.substring(0, name.length() - ".gz".length());
            }
            final int dot = name.indexOf('.');
            enriched = dot < 0 ? name + ".enriched" : name.substring(0, dot) + ".enriched" + name.substring(dot);
        }
        // Never write into an installation
        return Files.isDirectory(input) ? Path.of(enriched) : sbom.resolveSibling(enriched);
    }

    private static final class ConsoleLog implements ScanLog {
        private final PrintStream out;
        private final boolean verbose;

        private ConsoleLog(final PrintStream out, final boolean verbose) {
            this.out = out;
            this.verbose = verbose;
        }

        @Override
        public void info(final String message) {
            if (verbose) {
                out.println(message);
            }
        }

        @Override
        public void progress(final String message) {
            out.println(message);
        }

        @Override
        public void warn(final String message) {
            out.println("Warning: " + message);
        }

        @Override
        public void debug(final String message) {
            if (verbose) {
                out.println(message);
            }
        }
    }

    static final class Version implements CommandLine.IVersionProvider {
        @Override
        public String[] getVersion() {
            final String version = Main.class.getPackage().getImplementationVersion();
            return new String[] { "wildfly-cve-scanner " + (version == null ? "(development)" : version) };
        }
    }
}
