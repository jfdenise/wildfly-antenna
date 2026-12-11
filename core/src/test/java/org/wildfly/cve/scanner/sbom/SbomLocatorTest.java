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
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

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

    private Path jar(final String entry, final boolean compressed) throws IOException {
        final Path jar = dir.resolve("server-bootable.jar");
        try (InputStream in = getClass().getResourceAsStream("/mixed-sbom.cdx.json");
                ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(jar))) {
            zip.putNextEntry(new ZipEntry("META-INF/MANIFEST.MF"));
            zip.write("Manifest-Version: 1.0\n".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
            zip.putNextEntry(new ZipEntry(entry));
            if (compressed) {
                final GZIPOutputStream gz = new GZIPOutputStream(zip);
                in.transferTo(gz);
                gz.finish();
            } else {
                in.transferTo(zip);
            }
            zip.closeEntry();
        }
        return jar;
    }

    @Test
    void readerReadsPlainSbomOfBootableJar() throws IOException {
        final Path jar = jar("META-INF/sbom/sbom.cdx.json", false);
        assertThat(SbomLocator.isArchive(jar)).isTrue();
        assertThat(SbomReader.read(jar).components()).hasSize(3);
    }

    @Test
    void readerReadsCompressedSbomOfBootableJar() throws IOException {
        assertThat(SbomReader.read(jar("META-INF/sbom/sbom.cdx.json.gz", true)).components()).hasSize(3);
    }

    @Test
    void bootableJarWithoutSbomIsRejected() throws IOException {
        final Path jar = jar("other/file.json", false);
        assertThatThrownBy(() -> SbomReader.read(jar)).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("META-INF/sbom/sbom.cdx.json");
    }

    @Test
    void compressedSbomIsRecognizedWhateverItsName() throws IOException {
        final Path gz = dir.resolve("sbom.bin");
        try (InputStream in = getClass().getResourceAsStream("/mixed-sbom.cdx.json");
                OutputStream out = new GZIPOutputStream(Files.newOutputStream(gz))) {
            in.transferTo(out);
        }
        assertThat(SbomLocator.isCompressed(gz)).isTrue();
        assertThat(SbomLocator.isArchive(gz)).isFalse();
        assertThat(SbomReader.read(gz).components()).hasSize(3);
    }

    @Test
    void plainSbomIsNeitherCompressedNorAnArchive() throws IOException {
        final Path file = Files.writeString(dir.resolve("sbom.json"), "{}");
        assertThat(SbomLocator.isCompressed(file)).isFalse();
        assertThat(SbomLocator.isArchive(file)).isFalse();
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
