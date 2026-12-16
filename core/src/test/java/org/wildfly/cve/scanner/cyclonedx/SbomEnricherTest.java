/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.cyclonedx;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.cyclonedx.model.Component;
import org.cyclonedx.model.Property;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.wildfly.cve.scanner.engine.ScanResult;
import org.wildfly.cve.scanner.model.AffectedComponent;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.model.SourceRef;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;
import org.wildfly.cve.scanner.sbom.SbomReader;
import org.wildfly.cve.scanner.sbom.ScannedSbom;

class SbomEnricherTest {

    @TempDir
    Path dir;

    private ScannedSbom read(final String resource) throws IOException {
        final Path file = dir.resolve("sbom.cdx.json");
        try (InputStream in = getClass().getResourceAsStream(resource)) {
            Files.copy(in, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        return SbomReader.read(file);
    }

    private static ScanResult result(final ScannedSbom sbom, final VulnerabilityRecord... vulnerabilities) {
        final List<SbomComponent> affected = new ArrayList<>();
        for (VulnerabilityRecord vulnerability : vulnerabilities) {
            for (AffectedComponent a : vulnerability.affected()) {
                sbom.components().stream().filter(c -> c.bomRef().equals(a.bomRef())).findFirst()
                        .ifPresent(affected::add);
            }
        }
        return new ScanResult(sbom.components().size(), 0, List.of(vulnerabilities), affected, null, sbom.components());
    }

    private static List<Component> flatten(final List<Component> components) {
        final List<Component> all = new ArrayList<>();
        for (Component component : components) {
            all.add(component);
            if (component.getComponents() != null) {
                all.addAll(flatten(component.getComponents()));
            }
        }
        return all;
    }

    private static String property(final Component component, final String name) {
        return component.getProperties() == null ? null
                : component.getProperties().stream().filter(p -> name.equals(p.getName())).map(Property::getValue)
                        .findFirst().orElse(null);
    }

    @Test
    void recordsWhoOwnsTheVulnerableComponentsAndWhatToDo() throws IOException {
        final ScannedSbom sbom = read("/bootable-sbom.cdx.json");
        final VulnerabilityRecord application = new VulnerabilityRecord("CVE-1", SourceRef.osv("CVE-1"))
                .addAffected(new AffectedComponent("pkg:maven/org.apache.commons/commons-text@1.9", "1.9", "1.10.0"));
        final VulnerabilityRecord server = new VulnerabilityRecord("CVE-2", SourceRef.osv("CVE-2"))
                .addAffected(new AffectedComponent("pkg:maven/com.acme/server-lib@2.0.0", "2.0.0"));

        SbomEnricher.enrich(sbom.bom(), result(sbom, application, server));

        final List<Component> components = flatten(sbom.bom().getComponents());
        final Component text = components.stream().filter(c -> "commons-text".equals(c.getName())).findFirst()
                .orElseThrow();
        assertThat(property(text, SbomEnricher.OWNER_TYPE_PROPERTY)).isEqualTo("application");
        assertThat(property(text, SbomEnricher.OWNER_PROPERTY)).isEqualTo("org.acme:shop");
        final Component lib = components.stream().filter(c -> "server-lib".equals(c.getName())).findFirst()
                .orElseThrow();
        assertThat(property(lib, SbomEnricher.OWNER_TYPE_PROPERTY)).isEqualTo("server");
        assertThat(property(lib, SbomEnricher.OWNER_PROPERTY)).isEqualTo("WildFly 41.0.1.Final");
        // Only the vulnerable components are marked
        final Component packaged = components.stream().filter(c -> "packaged-lib".equals(c.getName())).findFirst()
                .orElseThrow();
        assertThat(property(packaged, SbomEnricher.OWNER_TYPE_PROPERTY)).isNull();

        assertThat(sbom.bom().getVulnerabilities()).filteredOn(v -> "CVE-1".equals(v.getId()))
                .singleElement().satisfies(v -> assertThat(v.getRecommendation()).isEqualTo(
                        "Application (org.acme:shop): upgrade org.apache.commons:commons-text 1.9 to 1.10.0, "
                                + "then rebuild the application."));
        assertThat(sbom.bom().getVulnerabilities()).filteredOn(v -> "CVE-2".equals(v.getId()))
                .singleElement().satisfies(v -> assertThat(v.getRecommendation())
                        .isEqualTo("Server (WildFly 41.0.1.Final): update the server."));
    }

    @Test
    void addsNothingWhenTheSbomHasNoApplication() throws IOException {
        final ScannedSbom sbom = read("/mixed-sbom.cdx.json");
        final VulnerabilityRecord vulnerability = new VulnerabilityRecord("CVE-1", SourceRef.osv("CVE-1"))
                .addAffected(new AffectedComponent("pkg:maven/com.acme/upstream-lib@2.0.0?type=jar", "2.0.0"));

        SbomEnricher.enrich(sbom.bom(), result(sbom, vulnerability));

        assertThat(sbom.bom().getVulnerabilities()).singleElement()
                .satisfies(v -> assertThat(v.getRecommendation()).isNull());
        assertThat(flatten(sbom.bom().getComponents())).allSatisfy(
                c -> assertThat(property(c, SbomEnricher.OWNER_TYPE_PROPERTY)).isNull());
    }
}
