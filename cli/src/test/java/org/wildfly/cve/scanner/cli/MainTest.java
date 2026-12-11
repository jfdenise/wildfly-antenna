/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.cli;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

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
            zip.write("{}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        assertThat(Main.defaultOutput(jar)).isEqualTo(dir.resolve("server-bootable.enriched.cdx.json"));
    }

    @Test
    void outputOfInstallationIsNotInsideIt() throws IOException {
        Files.writeString(dir.resolve("sbom.cdx.json.gz"), "x");
        assertThat(Main.defaultOutput(dir)).isEqualTo(Path.of("sbom.enriched.cdx.json"));
    }
}
