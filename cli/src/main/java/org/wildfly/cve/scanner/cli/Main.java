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
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Collectors;

import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.deployment.ManagementConnection;
import org.wildfly.cve.scanner.deployment.ManagementException;
import org.wildfly.cve.scanner.deployment.ModuleCollection;
import org.wildfly.cve.scanner.deployment.ModuleCollector;
import org.wildfly.cve.scanner.deployment.ModulesReport;
import org.wildfly.cve.scanner.deployment.ServerCheck;
import org.wildfly.cve.scanner.engine.CveScanner;
import org.wildfly.cve.scanner.engine.ScanOptions;
import org.wildfly.cve.scanner.engine.ScanResult;
import org.wildfly.cve.scanner.diff.VulnerabilityDiff;
import org.wildfly.cve.scanner.jvm.JvmSpec;
import org.wildfly.cve.scanner.report.DiffTable;
import org.wildfly.cve.scanner.report.FindingsTable;
import org.wildfly.cve.scanner.manifest.ManifestResolver;
import org.wildfly.cve.scanner.manifest.ManifestScanner;
import org.wildfly.cve.scanner.sbom.SbomLocator;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.sbom.SbomReader;
import org.wildfly.cve.scanner.sbom.ScannedSbom;
import org.wildfly.cve.scanner.suppression.SuppressionsSource;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

/**
 * Command line entry point: scans a CycloneDX SBOM or a channel manifest and prints the vulnerabilities found, and
 * optionally writes the SBOM enriched with them.
 */
@Command(name = "wildfly-antenna", mixinStandardHelpOptions = true, versionProvider = Main.Version.class,
        description = "Scans a CycloneDX SBOM (compressed or not), the SBOM of an installation, the SBOM embedded in a bootable JAR "
                + "or the streams of a channel manifest (--manifest) against Red Hat CSAF VEX data and OSV.dev. Prints the "
                + "vulnerabilities found, and with --enriched-sbom or --output writes the SBOM enriched with them (not for a "
                + "manifest).",
        subcommands = { Main.DiffCommand.class })
public final class Main implements Callable<Integer> {

    @Parameters(index = "0", arity = "0..1", paramLabel = "SBOM|DIR|JAR",
            description = "The CycloneDX JSON SBOM to scan, gzip compressed or not, an installation directory "
                    + "containing sbom.cdx.json or sbom.cdx.json.gz, or a bootable JAR containing "
                    + "META-INF/sbom/sbom.cdx.json or sbom.cdx.json.gz. Not used with --manifest.")
    private Path input;

    @Option(names = "--manifest", split = ",", paramLabel = "GAV",
            description = "Scans the streams of a WildFly channel manifest, resolved from Maven, e.g. "
                    + "org.wildfly.channels:wildfly:42.0.1.Final, instead of an SBOM. Without version "
                    + "(org.wildfly.channels:wildfly), the latest final version is scanned. The manifests it requires are "
                    + "scanned too. Can be repeated or comma separated. No SBOM is written, only the findings table "
                    + "is displayed.")
    private List<String> manifests;

    @Option(names = "--enriched-sbom",
            description = "Writes the SBOM enriched with the vulnerabilities found, which is not written by default "
                    + "(to <name>.enriched.cdx.json next to the SBOM file or bootable JAR, or in the current directory "
                    + "when scanning an installation directory, unless --output is given).")
    private boolean enrichedSbom;

    @Option(names = { "-o", "--output" }, paramLabel = "FILE",
            description = "The file to write the enriched SBOM to. Implies --enriched-sbom.")
    private Path output;

    @Option(names = "--management-url", paramLabel = "URL", arity = "0..1", fallbackValue = ManagementConnection.DEFAULT_URL,
            description = "Asks the running server at this management URL which modules each of its deployments depends on, "
                    + "and displays them. Without a value, " + ManagementConnection.DEFAULT_URL + " is used. The server must "
                    + "answer, otherwise the scan fails. Needs no credentials on the host of the server; for another host "
                    + "set WILDFLY_ANTENNA_USER and WILDFLY_ANTENNA_PASSWORD. http is only accepted for a loopback address, "
                    + "use https otherwise. Give it after the SBOM, or as --management-url=URL, as the value is optional. "
                    + "Not used with --manifest.")
    private String managementUrl;

    @Mixin
    private ScanOptionsMixin scanOptions = new ScanOptionsMixin();

    public static void main(final String[] args) {
        System.exit(new CommandLine(new Main()).execute(args));
    }

    @Override
    public Integer call() throws IOException {
        final boolean scanManifests = manifests != null && !manifests.isEmpty();
        if (managementUrl != null && managementUrl.isBlank()) {
            // --management-url= gives an empty value, which means the default as no value does
            managementUrl = ManagementConnection.DEFAULT_URL;
        }
        if (input == null && managementUrl != null && !managementUrl.contains("://")) {
            System.err.println("Error: --management-url took " + managementUrl + " as its value, give the SBOM first, or "
                    + "write --management-url=URL");
            return 1;
        }
        if (scanManifests == (input != null)) {
            System.err.println("Error: specify either an SBOM, an installation or a bootable JAR to scan, or --manifest");
            return 1;
        }
        if (scanManifests && (output != null || enrichedSbom)) {
            System.err.println("Error: --output and --enriched-sbom cannot be used with --manifest, no SBOM is written");
            return 1;
        }
        if (scanManifests && managementUrl != null) {
            System.err.println("Error: --management-url cannot be used with --manifest, a manifest is not a server");
            return 1;
        }
        final ConsoleLog log = new ConsoleLog(System.err, scanOptions.verbose, color());
        final ScanOptions options;
        try {
            options = scanOptions.toScanOptions(log, scanManifests);
        } catch (IllegalArgumentException e) {
            System.err.println("Error: " + e.getMessage());
            return 1;
        }
        if (scanManifests) {
            final ManifestScanner manifestScanner = new ManifestScanner(CveScanner.create(options),
                    ManifestResolver.maven(), options.log());
            final ScanResult result;
            try {
                result = manifestScanner.scan(manifests);
            } catch (IllegalArgumentException e) {
                System.err.println("Error: " + e.getMessage());
                return 1;
            }
            System.err.println("Scanned " + result.totalComponents() + " streams: " + result.vulnerabilities().size()
                    + " vulnerabilities affecting " + result.affectedComponents().size() + " streams");
            System.err.println("Jakarta EE platform: " + result.platform().summary());
            if (options.jvm() != null) {
                System.err.println(scanOptions.jvmLine(options));
            }
            FindingsTable.lines(result, scanOptions.width, color()).forEach(System.out::println);
            return 0;
        }
        final boolean writeSbom = enrichedSbom || output != null;
        final Path target;
        try {
            target = !writeSbom ? null : output != null ? output : defaultOutput(input);
        } catch (IllegalArgumentException e) {
            System.err.println("Error: " + e.getMessage());
            return 1;
        }
        // Asked first: a server that does not answer fails the scan at once, before the lookups and any file is written
        final ModuleCollection modules;
        try {
            modules = managementUrl == null ? null : collectModules(log);
        } catch (ManagementException e) {
            System.err.println("Error: " + e.getMessage());
            return 1;
        }
        final ScanResult result;
        try {
            final CveScanner scanner = CveScanner.create(options);
            result = writeSbom ? scanner.scan(input, target) : scanner.scan(input);
        } catch (IllegalArgumentException e) {
            System.err.println("Error: " + e.getMessage());
            return 1;
        }
        System.err.println("Scanned " + result.totalComponents() + " components: " + result.vulnerabilities().size()
                + " vulnerabilities affecting " + result.affectedComponents().size() + " components");
        System.err.println("Jakarta EE platform: " + result.platform().summary());
        if (!result.deployments().isEmpty()) {
            System.err.println("Deployments: " + result.deployments().size() + " ("
                    + String.join(", ", result.deployments()) + ")");
        }
        System.err.println(scanOptions.jvmLine(options));
        if (modules != null) {
            printModules(modules, result, log);
        }
        if (writeSbom) {
            System.err.println("Enriched SBOM written to " + target);
        }
        FindingsTable.lines(result, scanOptions.width, color()).forEach(System.out::println);
        return 0;
    }

    /**
     * Asks the running server which modules its deployments depend on.
     *
     * @throws ManagementException if the URL is invalid, or the server does not answer
     */
    private ModuleCollection collectModules(final ScanLog log) {
        quietManagementLibraries();
        final String user = System.getenv("WILDFLY_ANTENNA_USER");
        final String password = System.getenv("WILDFLY_ANTENNA_PASSWORD");
        try (ManagementConnection connection = ManagementConnection.connect(managementUrl, user,
                password == null ? null : password.toCharArray(), scanOptions.timeoutSeconds)) {
            try {
                return new ModuleCollector(connection, log).collect();
            } catch (ManagementException e) {
                // Whether it is the authentication that failed is not told apart. Only https can be another host (http is
                // loopback only, where no credentials are needed), so only then say what could fix it
                throw user == null && "https".equals(connection.uri().getScheme())
                        ? new ManagementException(e.getMessage()
                        + " (if the server requires authentication, set WILDFLY_ANTENNA_USER and "
                        + "WILDFLY_ANTENNA_PASSWORD)", e)
                        : e;
            }
        }
    }

    private void printModules(final ModuleCollection modules, final ScanResult result, final ScanLog log) {
        // Only an installation tells what is on the disk, an SBOM or a bootable JAR do not tell the deployments of the server
        final List<String> onDisk = Files.isDirectory(input) ? result.deployments() : null;
        ServerCheck.compare(sbomVersion(), onDisk, modules).forEach(log::warn);
        ModulesReport.lines(modules, scanOptions.verbose).forEach(System.err::println);
    }

    /**
     * @return the version of the main component of the scanned SBOM, {@code null} if it has none
     */
    private String sbomVersion() {
        final org.cyclonedx.model.Metadata metadata = SbomReader.read(input).bom().getMetadata();
        return metadata == null || metadata.getComponent() == null ? null : metadata.getComponent().getVersion();
    }

    /**
     * The libraries of the management client log what they are at {@code INFO} with {@code java.util.logging}, which
     * is noise for a command line tool: only the warnings are kept.
     */
    private static void quietManagementLibraries() {
        for (String name : new String[] { "org.jboss", "org.xnio", "org.wildfly" }) {
            Logger.getLogger(name).setLevel(Level.WARNING);
        }
    }

    /**
     * Subcommand that computes vulnerability differences between a baseline and a target, each being channel
     * manifests, an SBOM, an installation or a bootable JAR.
     */
    @Command(name = "diff", mixinStandardHelpOptions = true,
            description = "Scans a baseline and a target, each being WildFly channel manifests, an SBOM, an installation "
                    + "or a bootable JAR, and diffs their vulnerabilities, reporting what is fixed, introduced, and "
                    + "unresolved.")
    public static final class DiffCommand implements Callable<Integer> {

        @Option(names = "--baseline", required = true, split = ",", paramLabel = "GAV|SBOM|DIR|JAR",
                description = "The baseline: either WildFly channel manifest GAV(s), e.g. "
                        + "org.wildfly.channels:wildfly:39.0.0.Final, can be repeated or comma separated, or one CycloneDX "
                        + "SBOM, installation directory or bootable JAR, as when scanning.")
        private List<String> baseline;

        @Option(names = "--target", required = true, split = ",", paramLabel = "GAV|SBOM|DIR|JAR",
                description = "The target: either WildFly channel manifest GAV(s), e.g. "
                        + "org.wildfly.channels:wildfly:42.0.1.Final, can be repeated or comma separated, or one CycloneDX "
                        + "SBOM, installation directory or bootable JAR, as when scanning.")
        private List<String> target;

        @Mixin
        private ScanOptionsMixin scanOptions = new ScanOptionsMixin();

        @Override
        public Integer call() {
            final ConsoleLog log = new ConsoleLog(System.err, scanOptions.verbose, color());
            final ScanOptions options;
            try {
                options = scanOptions.toScanOptions(log, true);
            } catch (IllegalArgumentException e) {
                System.err.println("Error: " + e.getMessage());
                return 1;
            }
            final CveScanner scanner = CveScanner.create(options);
            final VulnerabilityDiff diffResult;
            try {
                final Side baselineSide = Side.of("baseline", baseline);
                final Side targetSide = Side.of("target", target);
                // Against an SBOM, the manifests are reduced to the artifacts it contains
                final ScanResult baselineResult = baselineSide.scan(scanner, options, targetSide.artifacts());
                final ScanResult targetResult = targetSide.scan(scanner, options, baselineSide.artifacts());
                diffResult = VulnerabilityDiff.between(baselineResult, targetResult, baselineSide.manifests() != null,
                        targetSide.manifests() != null);
            } catch (IllegalArgumentException e) {
                System.err.println("Error: " + e.getMessage());
                return 1;
            }
            System.err.println("Jakarta EE platform: baseline " + diffResult.baseline().platform().summary()
                    + ", target " + diffResult.target().platform().summary());
            if (options.jvm() != null) {
                System.err.println(scanOptions.jvmLine(options));
            }
            System.err.println("Vulnerability diff: " + diffResult.fixed().size() + " fixed, "
                    + diffResult.introduced().size() + " introduced, " + diffResult.unresolved().size()
                    + " unresolved");
            DiffTable.lines(diffResult, scanOptions.width, color()).forEach(System.out::println);
            return 0;
        }

        /**
         * One side of the diff: either an SBOM, an installation or a bootable JAR, read from the file or directory the
         * value names, or channel manifests, given by their coordinates.
         */
        private record Side(String name, List<String> manifests, ScannedSbom sbom) {

            static Side of(final String name, final List<String> values) {
                final List<String> paths = values.stream().filter(v -> Files.exists(Path.of(v))).toList();
                if (paths.isEmpty()) {
                    return new Side(name, values, null);
                }
                if (values.size() != 1) {
                    throw new IllegalArgumentException("The " + name + " must be one SBOM, installation or bootable JAR, "
                            + "or manifest coordinates, not a mix of them");
                }
                return new Side(name, null, SbomReader.read(Path.of(values.get(0))));
            }

            /**
             * @return the {@code groupId:artifactId} of the components of the SBOM, the ones shaded into another
             *         component included, {@code null} for manifests, which contain no more than what they list
             */
            Set<String> artifacts() {
                if (sbom == null) {
                    return null;
                }
                return sbom.components().stream().map(SbomComponent::displayName).collect(Collectors.toSet());
            }

            /**
             * @param other the artifacts the other side contains, {@code null} if it is manifests too, in which case
             *        all the streams are scanned
             */
            ScanResult scan(final CveScanner scanner, final ScanOptions options, final Set<String> other) {
                if (sbom != null) {
                    options.log().progress("Scanning " + name + " SBOM");
                    return scanner.scan(sbom);
                }
                options.log().progress("Scanning " + name + " manifests: " + String.join(", ", manifests));
                return new ManifestScanner(scanner, ManifestResolver.maven(), options.log()).scan(manifests, other);
            }
        }
    }

    /**
     * Options common to SBOM, manifest scanning, and diffing.
     */
    public static class ScanOptionsMixin {

        @Option(names = "--cpe", paramLabel = "CPE",
                description = "The CPE of the product, replacing the ones declared in the SBOM, "
                        + "e.g. cpe:/a:redhat:jboss_enterprise_application_platform:8.1")
        String cpe;

        @Option(names = "--suppressions", paramLabel = "FILE|URL", defaultValue = SuppressionsSource.WILDFLY_DEFAULT,
                description = "The suppressions YAML file or https URL listing the CVEs triaged as not affecting WildFly "
                        + "(default: ${DEFAULT-VALUE}, the file of wildfly-security/wildfly-sca-scanner). Applied only when "
                        + "the SBOM contains no Red Hat built component, never to a JBoss EAP SBOM, in which case nothing "
                        + "is fetched. Rules past their 'until' date are ignored.")
        String suppressions;

        @Option(names = "--no-suppressions", description = "Report every vulnerability, do not apply any suppression.")
        boolean noSuppressions;

        @Option(names = "--kev", description = "Look the vulnerabilities up in the CISA Known Exploited Vulnerabilities "
                + "catalog, to tell which CVEs are known to be exploited (disabled by default).")
        boolean kev;

        @Option(names = "--epss", description = "Look the vulnerabilities up in FIRST EPSS, to add their probability of "
                + "exploitation in the next 30 days (disabled by default).")
        boolean epss;

        @Option(names = "--nvd-fallback", description = "For the components OSV.dev reports nothing for, whose Maven "
                + "artifact is in the CPE mappings, also ask NVD for the CVEs of their CPE and version. Such findings are "
                + "marked as lower confidence. Without an NVD API key (environment variable NVD_API_KEY) NVD allows 5 "
                + "requests per 30 seconds, so the first scan can take minutes; the answers are then cached.")
        boolean nvdFallback;

        @Option(names = "--cpe-mappings", paramLabel = "FILE|URL", description = "The YAML file or https URL mapping Maven "
                + "artifacts to NVD CPEs, used by --nvd-fallback (default: the mappings bundled with the scanner).")
        String cpeMappings;

        @Option(names = "--jvm", paramLabel = "VENDOR:VERSION", description = "The JVM the server runs on, whose OpenJDK "
                + "vulnerabilities are reported (default: the JVM running the scanner). VENDOR is one of: "
                + "temurin, redhat, or openjdk for any other build of OpenJDK (Zulu, Corretto, Oracle OpenJDK, ...). "
                + "VERSION is the one of 'java -version', e.g. temurin:21.0.7, openjdk:17.0.16. For the Red Hat build of "
                + "OpenJDK (21 and later), the full version of its package is needed, as 'java -version' does not show "
                + "it ('rpm -q java-21-openjdk'), e.g. redhat:21.0.13.1.2 or redhat:21.0.13.1.2-1.0 with the build.")
        String jvm;

        @Option(names = "--no-jvm", description = "Do not scan the JVM.")
        boolean noJvm;

        @Option(names = "--cache-dir", paramLabel = "DIR", description = "Where the answers of the services are cached "
                + "(default: ${DEFAULT-VALUE}).", defaultValue = "${sys:user.home}/" + ScanOptions.DEFAULT_CACHE_DIRECTORY_NAME)
        Path cacheDir;

        @Option(names = "--no-cache", description = "Do not cache the answers of the services.")
        boolean noCache;

        @Option(names = "--cache-max-age", paramLabel = "HOURS", defaultValue = "24",
                description = "How long a cached answer is used before being downloaded again (default: ${DEFAULT-VALUE}). "
                        + "The vulnerability and VEX documents are kept 7 times longer.")
        long cacheMaxAgeHours;

        @Option(names = "--workers", paramLabel = "N", defaultValue = "20",
                description = "Number of concurrent requests (default: ${DEFAULT-VALUE}).")
        int workers;

        @Option(names = "--timeout", paramLabel = "SECONDS", defaultValue = "30",
                description = "Timeout of a request (default: ${DEFAULT-VALUE}).")
        int timeoutSeconds;

        @Option(names = "--width", paramLabel = "COLUMNS", description = "Maximum width of the findings table, long names "
                + "and versions are shortened to fit (default: ${DEFAULT-VALUE}).", defaultValue = "120")
        int width;

        @Option(names = { "-v", "--verbose" }, description = "Print the progress of the scan.")
        boolean verbose;

        /**
         * @param options the options of the scan
         * @return the line telling the JVM of the scan, and where it comes from
         */
        String jvmLine(final ScanOptions options) {
            if (options.jvm() != null) {
                return "JVM: " + options.jvm().display() + (jvm != null ? " (--jvm)" : " (the JVM running the scanner)");
            }
            if (noJvm) {
                return "JVM: none (--no-jvm)";
            }
            return "JVM: none (the JVM running the scanner is not supported, use --jvm)";
        }

        ScanOptions toScanOptions(final ScanLog log, final boolean isManifestScan) {
            if (cacheMaxAgeHours < 1) {
                throw new IllegalArgumentException("--cache-max-age must be at least 1 hour");
            }
            if (noJvm && jvm != null) {
                throw new IllegalArgumentException("--jvm and --no-jvm cannot be used together");
            }
            final JvmSpec jvmSpec;
            if (noJvm) {
                jvmSpec = null;
            } else if (jvm != null) {
                jvmSpec = JvmSpec.parse(jvm);
            } else {
                jvmSpec = isManifestScan ? null : JvmSpec.running(log).orElse(null);
            }
            return ScanOptions.builder()
                    .cacheDirectory(noCache ? null : cacheDir)
                    .cacheMaxAge(Duration.ofHours(cacheMaxAgeHours))
                    .workers(workers)
                    .timeout(Duration.ofSeconds(timeoutSeconds))
                    .cpeOverride(cpe)
                    .suppressions(noSuppressions ? null : suppressions)
                    .kev(kev)
                    .epss(epss)
                    .nvdFallback(nvdFallback)
                    .cpeMappings(cpeMappings)
                    .nvdApiKey(System.getenv("NVD_API_KEY"))
                    .jvm(jvmSpec)
                    .log(log)
                    .build();
        }
    }

    /** Colors the findings on a terminal only: not when redirected, and not with NO_COLOR, see picocli's AUTO. */
    private static boolean color() {
        return CommandLine.Help.Ansi.AUTO.enabled();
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
        private static final String RED = "\u001b[31m";
        private static final String RESET = "\u001b[0m";

        private final PrintStream out;
        private final boolean verbose;
        private final boolean color;

        private ConsoleLog(final PrintStream out, final boolean verbose, final boolean color) {
            this.out = out;
            this.verbose = verbose;
            this.color = color;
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

        /** In red, on a terminal. */
        @Override
        public void invalid(final String message) {
            out.println(color ? RED + "Warning: " + message + RESET : "Warning: " + message);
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
            return new String[] { "wildfly-antenna " + (version == null ? "(development)" : version) };
        }
    }
}
