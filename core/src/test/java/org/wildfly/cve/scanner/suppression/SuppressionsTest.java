/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.suppression;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.wildfly.cve.scanner.model.Ecosystem;
import org.wildfly.cve.scanner.model.SbomComponent;

class SuppressionsTest {

    private static final LocalDate TODAY = LocalDate.of(2026, 12, 10);

    private static final String YAML = """
            version: '1.0'
            suppressions:
            - id: cpe-grpc
              type: cpe-correction
              match:
                package-url: ^pkg:maven/io\\.grpc/grpc-api@.*$
              suppress:
                cpes:
                - cpe:/a:grpc:grpc
            - id: mina-core
              type: cve-triage
              match:
                package-url: ^pkg:maven/org\\.apache\\.mina/mina\\-core@.*$
              suppress:
                cves:
                - CVE-2021-41973
                - CVE-2021-41974
              until: '2027-10-30'
            - id: h2
              type: cve-triage
              match:
                package-url: ^pkg:maven/com\\.h2database/h2@.*$
              suppress:
                vulnerability-names:
                - cve-2018-14335
            - id: kafka
              type: cve-triage
              match:
                file-path: ^.*[/\\\\]kafka-clients-[^/\\\\]+\\.jar$
              suppress:
                cves:
                - CVE-2026-41115
              until: '2027-11-10'
            - id: old
              type: cve-triage
              match:
                package-url: ^pkg:maven/org\\.old/old@.*$
              suppress:
                cves:
                - CVE-2020-0001
              until: '2026-12-09'
            """;

    @TempDir
    Path dir;

    private Suppressions load(final String yaml) throws IOException {
        return Suppressions.load(Files.writeString(dir.resolve("suppressions.yaml"), yaml), TODAY);
    }

    private static SbomComponent component(final String purl, final String location) {
        return new SbomComponent(purl, "", "name", "1.0", purl, "", Ecosystem.MAVEN, location);
    }

    @Test
    void ignoresCpeCorrectionsAndExpiredRules() throws IOException {
        final Suppressions suppressions = load(YAML);
        assertThat(suppressions.size()).isEqualTo(3);
        assertThat(suppressions.expired()).isEqualTo(1);
        assertThat(suppressions.find(component("pkg:maven/io.grpc/grpc-api@1.70.0", ""), List.of("CVE-2023-0001")))
                .isEmpty();
        assertThat(suppressions.find(component("pkg:maven/org.old/old@1.0", ""), List.of("CVE-2020-0001"))).isEmpty();
    }

    @Test
    void matchesPackageUrlAndVulnerability() throws IOException {
        final Suppressions suppressions = load(YAML);
        final SbomComponent mina = component("pkg:maven/org.apache.mina/mina-core@2.1.3", "");

        assertThat(suppressions.find(mina, List.of("GHSA-xxxx", "CVE-2021-41973"))).contains("mina-core");
        assertThat(suppressions.find(mina, List.of("CVE-2021-41974"))).contains("mina-core");
        assertThat(suppressions.find(mina, List.of("CVE-2099-0001"))).isEmpty();
        assertThat(suppressions.find(component("pkg:maven/org.other/mina-core@2.1.3", ""), List.of("CVE-2021-41973")))
                .isEmpty();
    }

    @Test
    void vulnerabilityNamesAreCaseInsensitive() throws IOException {
        final Suppressions suppressions = load(YAML);
        assertThat(suppressions.find(component("pkg:maven/com.h2database/h2@2.2.224", ""), List.of("CVE-2018-14335")))
                .contains("h2");
    }

    @Test
    void matchesFilePathAgainstTheComponentLocation() throws IOException {
        final Suppressions suppressions = load(YAML);
        final List<String> ids = List.of("CVE-2026-41115");

        assertThat(suppressions.find(component("pkg:maven/org.apache.kafka/kafka-clients@4.2.2",
                "wildfly.zip!modules/system/layers/base/org/apache/kafka/client/main/kafka-clients-4.2.2.jar"), ids))
                .contains("kafka");
        assertThat(suppressions.find(component("pkg:maven/org.apache.kafka/kafka-clients@4.2.2", ""), ids)).isEmpty();
        assertThat(suppressions.find(component("pkg:maven/org.apache.kafka/kafka-clients@4.2.2",
                "wildfly.zip!modules/other.jar"), ids)).isEmpty();
    }

    @Test
    void ruleIsActiveUntilItsLastDay() throws IOException {
        final Path file = Files.writeString(dir.resolve("s.yaml"), YAML);
        assertThat(Suppressions.load(file, LocalDate.of(2026, 12, 9)).size()).isEqualTo(4);
        assertThat(Suppressions.load(file, LocalDate.of(2027, 10, 30)).size()).isEqualTo(3);
        assertThat(Suppressions.load(file, LocalDate.of(2027, 10, 31)).size()).isEqualTo(2);
    }

    @Test
    void fileWithoutRulesIsEmpty() throws IOException {
        assertThat(load("version: '1.0'\nsuppressions: []\n").isEmpty()).isTrue();
    }

    @Test
    void rejectsInvalidRules() {
        assertThatThrownBy(() -> load("suppressions:\n- id: a\n  suppress:\n    cves: [CVE-1-1]\n"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("matches nothing");
        assertThatThrownBy(() -> load(
                "suppressions:\n- id: a\n  match:\n    package-url: '['\n  suppress:\n    cves: [CVE-1-1]\n"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("invalid package-url");
        assertThatThrownBy(() -> load("suppressions:\n- id: a\n  match:\n    package-url: x\n  suppress:\n"
                + "    cves: [CVE-1-1]\n  until: tomorrow\n"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("until");
    }
}
