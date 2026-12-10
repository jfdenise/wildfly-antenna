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
    void outputOfInstallationIsNotInsideIt() throws IOException {
        Files.writeString(dir.resolve("sbom.cdx.json.gz"), "x");
        assertThat(Main.defaultOutput(dir)).isEqualTo(Path.of("sbom.enriched.cdx.json"));
    }
}
