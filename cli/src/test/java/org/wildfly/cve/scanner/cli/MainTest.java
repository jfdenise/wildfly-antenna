/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.cli;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class MainTest {

    @TempDir
    Path dir;

    @Test
    void outputNextToSbomFile() throws IOException {
        final Path sbom = Files.writeString(dir.resolve("my.sbom.cdx.json"), "{}");
        assertThat(Main.defaultOutput(sbom)).isEqualTo(dir.resolve("my.enriched.sbom.cdx.json"));
    }

    @Test
    void outputOfBootableJarIsNamedAfterTheJar() throws IOException {
        final Path jar = dir.resolve("server-bootable.jar");
        try (java.util.zip.ZipOutputStream zip = new java.util.zip.ZipOutputStream(Files.newOutputStream(jar))) {
            zip.putNextEntry(new java.util.zip.ZipEntry("META-INF/sbom/sbom.cdx.json"));
            zip.write("{}".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        assertThat(Main.defaultOutput(jar)).isEqualTo(dir.resolve("server-bootable.enriched.cdx.json"));
    }

    @Test
    void outputOfInstallationIsNotInsideIt() throws IOException {
        Files.writeString(dir.resolve("sbom.cdx.json.gz"), "x");
        assertThat(Main.defaultOutput(dir)).isEqualTo(Path.of("sbom.enriched.cdx.json"));
    }

    @Test
    void diffSubcommandRequiresBaselineAndTarget() {
        final ByteArrayOutputStream err = new ByteArrayOutputStream();
        final PrintStream originalErr = System.err;
        try {
            System.setErr(new PrintStream(err));
            final int exitCode = new CommandLine(new Main()).execute("diff");
            assertThat(exitCode).isNotZero();
            assertThat(err.toString(StandardCharsets.UTF_8)).contains("Missing required options: '--baseline=GAV|SBOM|DIR|JAR', '--target=GAV|SBOM|DIR|JAR'");
        } finally {
            System.setErr(originalErr);
        }
    }

    @Test
    void diffSubcommandRequiresTargetWhenBaselineGiven() {
        final ByteArrayOutputStream err = new ByteArrayOutputStream();
        final PrintStream originalErr = System.err;
        try {
            System.setErr(new PrintStream(err));
            final int exitCode = new CommandLine(new Main()).execute("diff", "--baseline",
                    "org.wildfly.channels:wildfly:39.0.0.Final");
            assertThat(exitCode).isNotZero();
            assertThat(err.toString(StandardCharsets.UTF_8)).contains("Missing required option: '--target=GAV|SBOM|DIR|JAR'");
        } finally {
            System.setErr(originalErr);
        }
    }

    @Test
    void diffSubcommandHelpDisplaysOptions() {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        final PrintStream originalOut = System.out;
        try {
            System.setOut(new PrintStream(out));
            final int exitCode = new CommandLine(new Main()).execute("diff", "--help");
            assertThat(exitCode).isZero();
            final String help = out.toString(StandardCharsets.UTF_8);
            assertThat(help).contains("--baseline=GAV|SBOM|DIR|JAR");
            assertThat(help).contains("--target=GAV|SBOM|DIR|JAR");
        } finally {
            System.setOut(originalOut);
        }
    }

    @Test
    void diffRejectsAnSbomMixedWithManifests() throws IOException {
        final Path sbom = Files.writeString(dir.resolve("sbom.cdx.json"), "{}");
        final String err = diffError("--baseline", sbom + ",org.wildfly.channels:wildfly:42.0.1.Final", "--target",
                "org.wildfly.channels:wildfly:42.0.1.Final");
        assertThat(err).contains("The baseline must be one SBOM, installation or bootable JAR, or manifest coordinates");
    }

    @Test
    void diffRejectsAMissingFileThatIsNotManifestCoordinates() {
        final String err = diffError("--baseline", dir.resolve("missing.cdx.json").toString(), "--target",
                dir.resolve("other.cdx.json").toString());
        assertThat(err).contains("Invalid manifest");
    }

    @Test
    void diffRejectsAnInstallationWithoutSbom() throws IOException {
        final Path installation = Files.createDirectory(dir.resolve("server"));
        final String err = diffError("--baseline", installation.toString(), "--target", installation.toString());
        assertThat(err).contains("No sbom.cdx.json or sbom.cdx.json.gz found in " + installation);
    }

    @Test
    void manifestScanRejectsTheEnrichedSbomOptions() {
        assertThat(scanError("--manifest", "org.wildfly.channels:wildfly:42.0.1.Final", "--enriched-sbom"))
                .contains("--output and --enriched-sbom cannot be used with --manifest");
        assertThat(scanError("--manifest", "org.wildfly.channels:wildfly:42.0.1.Final", "--output",
                dir.resolve("out.cdx.json").toString()))
                .contains("--output and --enriched-sbom cannot be used with --manifest");
    }

    @Test
    void managementUrlCannotBeUsedWithManifests() {
        assertThat(scanError("--manifest", "org.wildfly.channels:wildfly:42.0.1.Final", "--management-url"))
                .contains("--management-url cannot be used with --manifest");
    }

    @Test
    void managementUrlWithoutValueDoesNotSwallowTheInput() throws IOException {
        // As the value is optional, "--management-url DIR" would take the directory for the URL
        final String err = scanError("--management-url", dir.toString());
        assertThat(err).contains("took " + dir + " as its value").contains("--management-url=URL");
    }

    @Test
    void managementUrlRefusesHttpForAnotherHostBeforeScanning() throws IOException {
        final Path sbom = Files.writeString(dir.resolve("sbom.cdx.json"), "{}");
        assertThat(scanError(sbom.toString(), "--management-url=http://server.example.org:9990", "--no-cache"))
                .contains("http is only accepted for a loopback address");
    }

    @Test
    void managementUrlFailsWhenNoServerAnswers() throws IOException {
        // Port 9 (discard) is closed on any machine that runs the tests
        final Path sbom = Files.writeString(dir.resolve("sbom.cdx.json"), "{}");
        assertThat(scanError(sbom.toString(), "--management-url=http://127.0.0.1:9", "--no-cache", "--timeout", "5"))
                .contains("Cannot reach the management interface at http://127.0.0.1:9");
    }

    @Test
    void anEmptyManagementUrlMeansTheDefault() throws IOException {
        // "--management-url=" gives an empty value, it must be reported and used as the default, not as an empty URL
        try (java.net.Socket probe = new java.net.Socket()) {
            probe.connect(new java.net.InetSocketAddress("127.0.0.1", 9990), 500);
            org.junit.jupiter.api.Assumptions.abort("A server answers on the default management port");
        } catch (IOException expected) {
            // nothing listens, as needed
        }
        final Path sbom = Files.writeString(dir.resolve("sbom.cdx.json"), "{}");
        assertThat(scanError(sbom.toString(), "--management-url=", "--no-cache", "--timeout", "5"))
                .contains("Cannot reach the management interface at http://localhost:9990");
    }

    @Test
    void diffDoesNotAcceptManagementUrl() {
        final ByteArrayOutputStream err = new ByteArrayOutputStream();
        final PrintStream originalErr = System.err;
        try {
            System.setErr(new PrintStream(err));
            // A usage error is exit code 2 for picocli
            assertThat(new CommandLine(new Main()).execute("diff", "--baseline", "a:b:1", "--target", "a:b:2",
                    "--management-url")).isEqualTo(2);
            assertThat(err.toString(StandardCharsets.UTF_8)).contains("Unknown option");
        } finally {
            System.setErr(originalErr);
        }
    }

    @Test
    void helpDescribesTheManagementUrlOption() {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        final PrintStream originalOut = System.out;
        try {
            System.setOut(new PrintStream(out));
            assertThat(new CommandLine(new Main()).execute("--help")).isZero();
            assertThat(out.toString(StandardCharsets.UTF_8)).contains("--management-url[=URL]")
                    .contains("WILDFLY_ANTENNA_USER");
        } finally {
            System.setOut(originalOut);
        }
    }

    @Test
    void helpDescribesTheEnrichedSbomOption() {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        final PrintStream originalOut = System.out;
        try {
            System.setOut(new PrintStream(out));
            assertThat(new CommandLine(new Main()).execute("--help")).isZero();
            assertThat(out.toString(StandardCharsets.UTF_8)).contains("--enriched-sbom").contains("Implies");
        } finally {
            System.setOut(originalOut);
        }
    }

    private static String scanError(final String... options) {
        final ByteArrayOutputStream err = new ByteArrayOutputStream();
        final PrintStream originalErr = System.err;
        try {
            System.setErr(new PrintStream(err));
            assertThat(new CommandLine(new Main()).execute(options)).isEqualTo(1);
            return err.toString(StandardCharsets.UTF_8);
        } finally {
            System.setErr(originalErr);
        }
    }

    private static String diffError(final String... options) {
        final ByteArrayOutputStream err = new ByteArrayOutputStream();
        final PrintStream originalErr = System.err;
        try {
            System.setErr(new PrintStream(err));
            final String[] args = new String[options.length + 1];
            args[0] = "diff";
            System.arraycopy(options, 0, args, 1, options.length);
            assertThat(new CommandLine(new Main()).execute(args)).isEqualTo(1);
            return err.toString(StandardCharsets.UTF_8);
        } finally {
            System.setErr(originalErr);
        }
    }
}
