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
            assertThat(err.toString(StandardCharsets.UTF_8)).contains("Missing required options: '--baseline=GAV', '--target=GAV'");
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
            assertThat(err.toString(StandardCharsets.UTF_8)).contains("Missing required option: '--target=GAV'");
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
            assertThat(help).contains("--baseline=GAV");
            assertThat(help).contains("--target=GAV");
        } finally {
            System.setOut(originalOut);
        }
    }
}
