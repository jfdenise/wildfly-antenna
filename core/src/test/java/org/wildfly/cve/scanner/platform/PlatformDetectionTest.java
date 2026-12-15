/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.platform;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.wildfly.cve.scanner.model.Ecosystem;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.platform.PlatformDetection.Status;

class PlatformDetectionTest {

    private static final PlatformRules RULES = PlatformRules.bundled();

    @Test
    void rangeBoundsAreInclusiveOrExclusive() {
        final VersionRange range = VersionRange.parse("[6.0,6.1)");
        assertThat(range.contains("6.0")).isTrue();
        assertThat(range.contains("6.0.0")).isTrue();
        assertThat(range.contains("6.0.3")).isTrue();
        assertThat(range.contains("6.1")).isFalse();
        assertThat(range.contains("6.1.0")).isFalse();
        assertThat(range.contains("5.9")).isFalse();
        assertThat(VersionRange.parse("[6.0,)").contains("7.0")).isTrue();
        assertThat(VersionRange.parse("(,6.0]").contains("6.0")).isTrue();
        assertThat(VersionRange.parse("[6.0]").contains("6.0.1")).isFalse();
    }

    @Test
    void invalidRangeIsRejected() {
        assertThatThrownBy(() -> VersionRange.parse("6.0")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> VersionRange.parse("[6.1,6.0)")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> VersionRange.parse("[,)")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void bundledRulesDescribeEe10AndEe11() {
        assertThat(RULES.platforms()).extracting(PlatformRules.Platform::id).containsExactly("11", "10");
        assertThat(RULES.platforms().get(0).name()).isEqualTo("Jakarta EE 11");
    }

    @Test
    void invalidRulesAreRejected() {
        assertThatThrownBy(() -> PlatformRules.parse("platform.10.name=EE 10", "t")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PlatformRules.parse("min-matches=1\nplatform.10.rule.a=g:a [1,2)", "t"))
                .hasMessageContaining("has no name");
        assertThatThrownBy(() -> PlatformRules.parse("min-matches=1\nplatform.10.name=x\nplatform.10.rule.a=g:a 1", "t"))
                .hasMessageContaining("Invalid version range");
        assertThatThrownBy(() -> PlatformRules.parse("min-matches=2\nplatform.10.name=x\nplatform.10.rule.a=g:a [1,2)", "t"))
                .hasMessageContaining("fewer than");
    }

    @Test
    void detectsEe10() {
        final PlatformDetection detection = PlatformDetection.detect(
                components("jakarta.servlet:jakarta.servlet-api:6.0.0", "jakarta.persistence:jakarta.persistence-api:3.1.0",
                        "jakarta.enterprise:jakarta.enterprise.cdi-api:4.0.1", "jakarta.ws.rs:jakarta.ws.rs-api:3.1.0"),
                RULES);
        assertThat(detection.status()).isEqualTo(Status.DETECTED);
        assertThat(detection.platform().id()).isEqualTo("10");
        assertThat(detection.matches().get("10")).hasSize(4);
    }

    @Test
    void detectsEe11() {
        final PlatformDetection detection = PlatformDetection.detect(
                components("jakarta.servlet:jakarta.servlet-api:6.1.0", "jakarta.persistence:jakarta.persistence-api:3.2.0",
                        "jakarta.ws.rs:jakarta.ws.rs-api:4.0.0"),
                RULES);
        assertThat(detection.status()).isEqualTo(Status.DETECTED);
        assertThat(detection.platform().name()).isEqualTo("Jakarta EE 11");
    }

    @Test
    void aTrimmedServerIsStillDetected() {
        // Only the Servlet API is left, the other specification APIs are absent: they say nothing
        assertThat(PlatformDetection.detect(components("jakarta.servlet:jakarta.servlet-api:6.1.0"), RULES).platform().id())
                .isEqualTo("11");
        assertThat(PlatformDetection.detect(components("jakarta.servlet:jakarta.servlet-api:6.0.0"), RULES).platform().id())
                .isEqualTo("10");
    }

    @Test
    void noSpecificationApiIsUnknown() {
        final PlatformDetection detection = PlatformDetection
                .detect(components("com.fasterxml.jackson.core:jackson-core:2.21.5"), RULES);
        assertThat(detection.status()).isEqualTo(Status.UNKNOWN);
        assertThat(detection.detected()).isEmpty();
    }

    @Test
    void mixedApisAreAConflict() {
        // Servlet 6.1 is EE 11, persistence 3.1 is EE 10
        final PlatformDetection detection = PlatformDetection.detect(
                components("jakarta.servlet:jakarta.servlet-api:6.1.0", "jakarta.persistence:jakarta.persistence-api:3.1.0"),
                RULES);
        assertThat(detection.status()).isEqualTo(Status.CONFLICT);
        assertThat(detection.platform()).isNull();
        assertThat(detection.describe()).contains("ambiguous");
    }

    @Test
    void shadedComponentsAreIgnored() {
        final List<SbomComponent> components = new ArrayList<>(components("jakarta.servlet:jakarta.servlet-api:6.1.0"));
        components.add(new SbomComponent("ref", "jakarta.persistence", "jakarta.persistence-api", "3.1.0",
                "pkg:maven/jakarta.persistence/jakarta.persistence-api@3.1.0", "", Ecosystem.MAVEN, "", "some-jar"));
        assertThat(PlatformDetection.detect(components, RULES).platform().id()).isEqualTo("11");
    }

    @Test
    void severalVersionsOfAnArtifactMatchWhenOneIsInRange() {
        final PlatformDetection detection = PlatformDetection.detect(
                components("jakarta.servlet:jakarta.servlet-api:6.0.0", "jakarta.servlet:jakarta.servlet-api:5.0.0"), RULES);
        assertThat(detection.platform().id()).isEqualTo("10");
    }

    @Test
    void summaryTellsThePlatformOrWhyItIsUnknown() {
        assertThat(PlatformDetection.detect(components("jakarta.servlet:jakarta.servlet-api:6.1.0",
                "jakarta.persistence:jakarta.persistence-api:3.2.0"), RULES).summary())
                .isEqualTo("Jakarta EE 11 (2 of 9 specification APIs found)");
        assertThat(PlatformDetection.detect(components("a:b:1"), RULES).summary()).startsWith("unknown");
        assertThat(PlatformDetection.detect(components("jakarta.servlet:jakarta.servlet-api:6.1.0",
                "jakarta.persistence:jakarta.persistence-api:3.1.0"), RULES).summary()).startsWith("ambiguous");
    }

    @Test
    void aScanResultReportsThePlatformOfItsComponents() {
        final org.wildfly.cve.scanner.engine.ScanResult result = new org.wildfly.cve.scanner.engine.ScanResult(1, 0,
                List.of(), List.of(), null, components("jakarta.servlet:jakarta.servlet-api:6.0.0"));
        assertThat(result.platform().summary()).startsWith("Jakarta EE 10");
    }

    private static List<SbomComponent> components(final String... gavs) {
        final List<SbomComponent> components = new ArrayList<>();
        for (String gav : gavs) {
            final String[] parts = gav.split(":");
            components.add(new SbomComponent(gav, parts[0], parts[1], parts[2],
                    "pkg:maven/" + parts[0] + "/" + parts[1] + "@" + parts[2], "", Ecosystem.MAVEN, ""));
        }
        return components;
    }
}
