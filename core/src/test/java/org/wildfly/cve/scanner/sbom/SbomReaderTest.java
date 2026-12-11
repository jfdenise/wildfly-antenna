/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.sbom;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.wildfly.cve.scanner.model.Ecosystem;
import org.wildfly.cve.scanner.model.SbomComponent;

class SbomReaderTest {

    @TempDir
    Path dir;

    private ScannedSbom read() throws IOException {
        final Path file = dir.resolve("sbom.cdx.json");
        try (InputStream in = getClass().getResourceAsStream("/mixed-sbom.cdx.json")) {
            Files.copy(in, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        return SbomReader.read(file);
    }

    @Test
    void flattensNestedComponents() throws IOException {
        final ScannedSbom sbom = read();
        assertThat(sbom.components()).extracting(SbomComponent::name)
                .containsExactly("downstream-lib", "upstream-lib", "nested");
        assertThat(sbom.components()).extracting(SbomComponent::ecosystem).containsOnly(Ecosystem.MAVEN);
    }

    @Test
    void nestedComponentsKnowTheComponentTheyAreNestedIn() throws IOException {
        final List<SbomComponent> components = read().components();
        assertThat(components).extracting(SbomComponent::shadedIn).containsExactly("", "", "com.acme:upstream-lib");
        assertThat(components.get(0).shaded()).isFalse();
        assertThat(components.get(2).shaded()).isTrue();
    }

    @Test
    void completesNestedComponentFromPurl() throws IOException {
        final SbomComponent nested = read().components().get(2);
        assertThat(nested.group()).isEqualTo("com.acme");
        assertThat(nested.displayName()).isEqualTo("com.acme:nested");
    }

    @Test
    void readsProductCpe() throws IOException {
        final ScannedSbom sbom = read();
        assertThat(sbom.productCpes().all()).hasSize(1);
        assertThat(sbom.productCpes().all().get(0).packageCpe())
                .isEqualTo("cpe:/a:redhat:jboss_enterprise_application_platform:8");
    }

    @Test
    void onlyRedHatBuildsUseTheProductCpe() throws IOException {
        final ScannedSbom sbom = read();
        assertThat(sbom.productCpes().resolve(sbom.components().get(0))).isPresent();
        assertThat(sbom.productCpes().resolve(sbom.components().get(1))).isEmpty();
    }
}
