/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.sbom;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.GZIPOutputStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SbomLocatorTest {

    @TempDir
    Path dir;

    @Test
    void fileIsReturnedAsIs() throws IOException {
        final Path file = Files.writeString(dir.resolve("any.json"), "{}");
        assertThat(SbomLocator.locate(file)).isEqualTo(file);
    }

    @Test
    void directoryProvidesPlainSbom() throws IOException {
        final Path file = Files.writeString(dir.resolve("sbom.cdx.json"), "{}");
        assertThat(SbomLocator.locate(dir)).isEqualTo(file);
    }

    @Test
    void directoryProvidesCompressedSbom() throws IOException {
        final Path file = Files.writeString(dir.resolve("sbom.cdx.json.gz"), "x");
        assertThat(SbomLocator.locate(dir)).isEqualTo(file);
        assertThat(SbomLocator.isCompressed(file)).isTrue();
    }

    @Test
    void plainSbomIsPreferredOverCompressedOne() throws IOException {
        final Path plain = Files.writeString(dir.resolve("sbom.cdx.json"), "{}");
        Files.writeString(dir.resolve("sbom.cdx.json.gz"), "x");
        assertThat(SbomLocator.locate(dir)).isEqualTo(plain);
    }

    @Test
    void directoryWithoutSbomIsRejected() {
        assertThatThrownBy(() -> SbomLocator.locate(dir)).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("sbom.cdx.json");
    }

    @Test
    void missingInputIsRejected() {
        assertThatThrownBy(() -> SbomLocator.locate(dir.resolve("nope"))).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("not found");
    }

    @Test
    void readerUncompressesSbom() throws IOException {
        final Path gz = dir.resolve("sbom.cdx.json.gz");
        try (InputStream in = getClass().getResourceAsStream("/mixed-sbom.cdx.json");
                OutputStream out = new GZIPOutputStream(Files.newOutputStream(gz))) {
            in.transferTo(out);
        }
        final ScannedSbom sbom = SbomReader.read(dir);
        assertThat(sbom.components()).hasSize(3);
    }
}
