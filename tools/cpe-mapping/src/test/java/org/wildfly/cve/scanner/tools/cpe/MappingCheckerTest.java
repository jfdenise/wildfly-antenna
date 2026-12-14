/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.tools.cpe;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.wildfly.cve.scanner.model.Ecosystem;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.nvd.CpeMappings;

class MappingCheckerTest {

    private static final String MAPPING = """
            mappings:
              "org.apache.activemq:artemis-core-client": "apache:activemq_artemis"
              "org.apache.activemq:artemis-server": "apache:activemq_artemis"
              "com.fasterxml.jackson.core:jackson-core": "fasterxml:jackson-core"
              "io.grpc:grpc-api": "grpc:grpc:java"
              "org.not.in:sbom": "gone:product"
              "org.resteasy:core": "redhat:resteasy"
              "org.resteasy:tracing": "redhat:resteasy"
            notMapped:
              "org.jakarta:api": "specification API"
            toCheck:
              "org.pending:lib": "a:lib, b:lib"
            """;

    private static SbomComponent maven(final String group, final String name, final String version) {
        return new SbomComponent("ref", group, name, version, "pkg:maven/" + group + "/" + name + "@" + version, "",
                Ecosystem.MAVEN, "");
    }

    private static final class Dictionary implements CpeDictionary {
        final List<String> asked = new ArrayList<>();
        private final Map<String, Entry> answers;

        Dictionary(final Map<String, Entry> answers) {
            this.answers = answers;
        }

        @Override
        public Entry lookUp(final String vendorProduct) {
            asked.add(vendorProduct);
            return answers.getOrDefault(vendorProduct, Entry.of(Status.CURRENT));
        }
    }

    private static CpeMappings mappings() throws IOException {
        return CpeMappings.parse(MAPPING, "test");
    }

    private static final List<SbomComponent> SBOM = List.of(
            maven("org.apache.activemq", "artemis-core-client", "2.40.0"),
            maven("org.apache.activemq", "artemis-server", "2.40.0"),
            maven("com.fasterxml.jackson.core", "jackson-core", "2.21.0"),
            maven("io.grpc", "grpc-api", "1.70.0"),
            maven("org.resteasy", "core", "7.0.6.Final"),
            maven("org.resteasy", "tracing", "2.0.2.Final"),
            maven("org.unmapped", "lib", "1.0"),
            maven("org.jakarta", "api", "3.0"),
            maven("org.pending", "lib", "2.0"),
            maven("org.rh", "built", "1.0.0.redhat-00001"),
            new SbomComponent("n", "", "left-pad", "1.0.0", "pkg:npm/left-pad@1.0.0", "", Ecosystem.NPM, ""));

    @Test
    void onlyTheProductsOfTheArtifactsInTheSbomAreAskedByDefault() throws IOException {
        final var dictionary = new Dictionary(Map.of());
        final var report = MappingChecker.check(mappings(), SBOM, dictionary, false, line -> {
        });
        assertThat(dictionary.asked).containsExactlyInAnyOrder("apache:activemq_artemis", "fasterxml:jackson-core",
                "grpc:grpc", "redhat:resteasy");
        assertThat(report.mappedInSbom()).isEqualTo(6);
    }

    @Test
    void allTheProductsAreAskedWithAll() throws IOException {
        final var dictionary = new Dictionary(Map.of());
        MappingChecker.check(mappings(), SBOM, dictionary, true, line -> {
        });
        assertThat(dictionary.asked).contains("gone:product").hasSize(5);
    }

    @Test
    void aDeprecatedProductWithAReplacementIsReplaceable() throws IOException {
        final var dictionary = new Dictionary(Map.of("apache:activemq_artemis", new CpeDictionary.Entry(
                CpeDictionary.Status.DEPRECATED, "apache:artemis", "")));
        final var report = MappingChecker.check(mappings(), SBOM, dictionary, false, line -> {
        });
        assertThat(report.replaceable()).singleElement().satisfies(product -> {
            assertThat(product.product()).isEqualTo("apache:activemq_artemis");
            assertThat(product.artifacts()).containsExactly("org.apache.activemq:artemis-core-client",
                    "org.apache.activemq:artemis-server");
        });
        assertThat(report.unresolved()).isEmpty();
    }

    @Test
    void anUnknownDeprecatedWithoutReplacementOrFailedProductNeedsADecision() throws IOException {
        final var dictionary = new Dictionary(Map.of(
                "apache:activemq_artemis", CpeDictionary.Entry.of(CpeDictionary.Status.UNKNOWN),
                "fasterxml:jackson-core", CpeDictionary.Entry.of(CpeDictionary.Status.DEPRECATED),
                "grpc:grpc", new CpeDictionary.Entry(CpeDictionary.Status.FAILED, "", "timeout")));
        final var report = MappingChecker.check(mappings(), SBOM, dictionary, false, line -> {
        });
        assertThat(report.unresolved()).extracting(MappingChecker.ProductCheck::product)
                .containsExactlyInAnyOrder("apache:activemq_artemis", "fasterxml:jackson-core", "grpc:grpc");
        assertThat(report.replaceable()).isEmpty();
    }

    @Test
    void aProductAskedForSeveralVersionsIsFlagged() throws IOException {
        final var report = MappingChecker.check(mappings(), SBOM, new Dictionary(Map.of()), false, line -> {
        });
        assertThat(report.mixedVersions()).containsOnlyKeys("redhat:resteasy");
        assertThat(report.mixedVersions().get("redhat:resteasy")).containsOnlyKeys("7.0.6", "2.0.2");
    }

    @Test
    void theSameArtifactAtTwoVersionsIsNotFlagged() throws IOException {
        final var report = MappingChecker.check(mappings(), List.of(maven("io.grpc", "grpc-api", "1.70.0"),
                maven("io.grpc", "grpc-api", "1.58.0")), new Dictionary(Map.of()), false, line -> {
                });
        assertThat(report.mixedVersions()).isEmpty();
    }

    @Test
    void anArtifactIsNewDecidedOrPendingAndRedHatBuildsAndNpmAreIgnored() throws IOException {
        final var report = MappingChecker.check(mappings(), SBOM, new Dictionary(Map.of()), false, line -> {
        });
        assertThat(report.newArtifacts()).containsOnlyKeys("org.unmapped:lib");
        assertThat(report.toCheck()).containsOnlyKeys("org.pending:lib");
        assertThat(report.notMappedInSbom()).isEqualTo(1);
    }
}
