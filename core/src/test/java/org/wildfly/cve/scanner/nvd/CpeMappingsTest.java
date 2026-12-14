/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.nvd;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.http.JsonHttpClient;
import org.wildfly.cve.scanner.model.Ecosystem;
import org.wildfly.cve.scanner.model.SbomComponent;

class CpeMappingsTest {

    @TempDir
    Path dir;

    private static SbomComponent maven(final String group, final String name, final String version) {
        return new SbomComponent("ref", group, name, version, "pkg:maven/" + group + "/" + name + "@" + version, "",
                Ecosystem.MAVEN, "");
    }

    private static CpeMappings parse(final String yaml) throws IOException {
        return CpeMappings.parse(yaml, "test");
    }

    @Test
    void exactMappingBuildsTheCpeOfTheVersion() throws IOException {
        final CpeMappings mappings = parse("mappings:\n  \"io.undertow:undertow-core\": \"redhat:undertow\"\n");
        assertThat(mappings.resolve(maven("io.undertow", "undertow-core", "2.2.20"))).contains(
                "cpe:2.3:a:redhat:undertow:2.2.20:*:*:*:*:*:*:*");
        assertThat(mappings.resolve(maven("io.undertow", "undertow-servlet", "2.2.20"))).isEmpty();
    }

    @Test
    void releaseQualifierIsDropped() throws IOException {
        final CpeMappings mappings = parse("mappings:\n  \"io.undertow:undertow-core\": \"redhat:undertow\"\n");
        assertThat(mappings.resolve(maven("io.undertow", "undertow-core", "2.2.20.Final"))).contains(
                "cpe:2.3:a:redhat:undertow:2.2.20:*:*:*:*:*:*:*");
    }

    @Test
    void aWildcardIsRejected() {
        assertThatThrownBy(() -> parse("mappings:\n  \"org.apache.lucene:lucene-*\": \"apache:lucene\"\n"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("lucene-*")
                .hasMessageContaining("wildcard");
        assertThatThrownBy(() -> parse("mappings:\n  \"org.apache.lucene:*\": \"apache:lucene\"\n"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void onlyTheListedArtifactsAreMapped() throws IOException {
        final CpeMappings mappings = parse("""
                mappings:
                  "org.apache.lucene:lucene-core": "apache:lucene"
                """);
        assertThat(mappings.resolve(maven("org.apache.lucene", "lucene-core", "9.1.0"))).contains(
                "cpe:2.3:a:apache:lucene:9.1.0:*:*:*:*:*:*:*");
        assertThat(mappings.resolve(maven("org.apache.lucene", "lucene-core-extra", "1.0.0"))).isEmpty();
    }

    @Test
    void redHatBuildsAreNeverMapped() throws IOException {
        final CpeMappings mappings = parse("mappings:\n  \"io.undertow:undertow-core\": \"redhat:undertow\"\n");
        assertThat(mappings.resolve(maven("io.undertow", "undertow-core", "2.2.20.Final-redhat-00001"))).isEmpty();
    }

    @Test
    void versionsThatAreNotCpeSafeAreNotMapped() throws IOException {
        final CpeMappings mappings = parse("mappings:\n  \"g:a\": \"v:p\"\n");
        assertThat(mappings.resolve(maven("g", "a", "1.0:*"))).isEmpty();
        assertThat(mappings.resolve(maven("g", "a", "${version}"))).isEmpty();
    }

    @Test
    void onlyMavenComponentsAreMapped() throws IOException {
        final CpeMappings mappings = parse("mappings:\n  \"g:a\": \"v:p\"\n");
        final SbomComponent npm = new SbomComponent("ref", "g", "a", "1.0", "pkg:npm/a@1.0", "", Ecosystem.NPM, "");
        assertThat(mappings.resolve(npm)).isEmpty();
    }

    @Test
    void aPlusInTheProductIsEscapedAsInACpeName() throws IOException {
        final CpeMappings mappings = parse("mappings:\n  \"com.nimbusds:nimbus-jose-jwt\": 'connect2id:nimbus_jose\\+jwt'\n");
        assertThat(mappings.resolve(maven("com.nimbusds", "nimbus-jose-jwt", "10.3.1"))).contains(
                "cpe:2.3:a:connect2id:nimbus_jose\\+jwt:10.3.1:*:*:*:*:*:*:*");
    }

    @Test
    void entriesAreListedAsWritten() throws IOException {
        assertThat(parse("mappings:\n  \"g:a\": \"v:p\"\n  \"g:b\": \"v:p:java\"\n").entries())
                .containsOnly(java.util.Map.entry("g:a", "v:p"), java.util.Map.entry("g:b", "v:p:java"));
    }

    @Test
    void theNotMappedAndToCheckSectionsAreReadAndNeverResolved() throws IOException {
        final CpeMappings mappings = parse("""
                mappings:
                  "g:a": "v:p"
                notMapped:
                  "g:b": "specification API"
                toCheck:
                  "g:c": "v:q, w:q"
                """);
        assertThat(mappings.notMapped()).containsOnly(java.util.Map.entry("g:b", "specification API"));
        assertThat(mappings.toCheck()).containsOnly(java.util.Map.entry("g:c", "v:q, w:q"));
        assertThat(mappings.resolve(maven("g", "b", "1.0"))).isEmpty();
        assertThat(mappings.resolve(maven("g", "c", "1.0"))).isEmpty();
        assertThat(parse("mappings:\n  \"g:a\": \"v:p\"\n").notMapped()).isEmpty();
    }

    @Test
    void anArtifactInTwoSectionsIsRejected() {
        assertThatThrownBy(() -> parse("mappings:\n  \"g:a\": \"v:p\"\nnotMapped:\n  \"g:a\": \"why\"\n"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("g:a")
                .hasMessageContaining("both mappings and notMapped");
        assertThatThrownBy(() -> parse("notMapped:\n  \"g:a\": \"why\"\ntoCheck:\n  \"g:a\": \"v:p\"\n"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("both notMapped and toCheck");
    }

    @Test
    void theOtherSectionsNeedATextAndRejectAWildcard() {
        assertThatThrownBy(() -> parse("notMapped:\n  \"g:a\": \"\"\n")).isInstanceOf(
                IllegalArgumentException.class).hasMessageContaining("g:a");
        assertThatThrownBy(() -> parse("toCheck:\n  \"g:*\": \"v:p\"\n")).isInstanceOf(
                IllegalArgumentException.class).hasMessageContaining("wildcard");
    }

    @Test
    void aTargetSoftwareIsPartOfTheCpe() throws IOException {
        final CpeMappings mappings = parse("mappings:\n  \"io.grpc:grpc-api\": \"grpc:grpc:java\"\n");
        assertThat(mappings.resolve(maven("io.grpc", "grpc-api", "1.70.0"))).contains(
                "cpe:2.3:a:grpc:grpc:1.70.0:*:*:*:*:java:*:*");
    }

    @Test
    void invalidEntryIsRejected() {
        assertThatThrownBy(() -> parse("mappings:\n  \"g:a\": \"not a cpe\"\n")).isInstanceOf(
                IllegalArgumentException.class).hasMessageContaining("g:a");
        assertThatThrownBy(() -> parse("mappings:\n  \"noColon\": \"v:p\"\n")).isInstanceOf(
                IllegalArgumentException.class);
    }

    @Test
    void everySectionOfTheBundledMappingIsSortedByGroupIdThenArtifactIdAndTheSectionsDoNotOverlap()
            throws IOException {
        final java.util.Map<String, java.util.List<String>> sections = new java.util.LinkedHashMap<>();
        try (java.io.InputStream in = CpeMappings.class.getResourceAsStream(CpeMappings.BUNDLED)) {
            String section = "";
            for (String line : new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).split("\n")) {
                if (!line.isBlank() && !line.startsWith(" ") && !line.startsWith("#")) {
                    section = line.substring(0, line.length() - 1);
                } else if (line.startsWith("  \"")) {
                    sections.computeIfAbsent(section, name -> new java.util.ArrayList<>())
                            .add(line.substring(3, line.indexOf('"', 3)));
                }
            }
        }
        final java.util.Comparator<String> byGroupThenArtifact = java.util.Comparator
                .comparing((String key) -> key.substring(0, key.indexOf(':')))
                .thenComparing(key -> key.substring(key.indexOf(':') + 1));
        assertThat(sections).containsKey(CpeMappings.MAPPINGS).containsKey(CpeMappings.NOT_MAPPED);
        sections.forEach((name, keys) -> assertThat(keys).as(name).isNotEmpty()
                .isSortedAccordingTo(byGroupThenArtifact).doesNotHaveDuplicates());
        final java.util.List<String> all = sections.values().stream().flatMap(java.util.List::stream).toList();
        assertThat(all).doesNotHaveDuplicates();
    }

    @Test
    void bundledMappingsAreValid() {
        final CpeMappings mappings = CpeMappings.bundled();
        assertThat(mappings.isEmpty()).isFalse();
        assertThat(mappings.resolve(maven("io.undertow", "undertow-core", "2.2.20.Final"))).contains(
                "cpe:2.3:a:redhat:undertow:2.2.20:*:*:*:*:*:*:*");
        assertThat(mappings.resolve(maven("org.bouncycastle", "bcprov-jdk18on", "1.78"))).isPresent();
        // versioned on its own, not with RESTEasy: it must not be checked against the RESTEasy CPE
        assertThat(mappings.resolve(maven("org.jboss.resteasy", "resteasy-core", "7.0.6.Final"))).isPresent();
        assertThat(mappings.resolve(maven("org.jboss.resteasy", "resteasy-tracing-api", "2.0.2.Final"))).isEmpty();
        // versioned on their own, not with the project of the CPE
        assertThat(mappings.resolve(maven("org.wildfly", "wildfly-naming-client", "2.0.1.Final"))).isEmpty();
        assertThat(mappings.resolve(maven("org.apache.cxf.xjcplugins", "cxf-xjc-ts", "4.1.3"))).isEmpty();
        assertThat(mappings.resolve(maven("io.opentelemetry", "opentelemetry-api", "1.48.0"))).isEmpty();
        assertThat(mappings.resolve(maven("io.vertx", "vertx-core", "4.5.35"))).contains(
                "cpe:2.3:a:eclipse:vert.x:4.5.35:*:*:*:*:*:*:*");
        assertThat(mappings.resolve(maven("io.vertx", "vertx-grpc-client", "4.5.35"))).contains(
                "cpe:2.3:a:eclipse:vert.x_grpc:4.5.35:*:*:*:*:*:*:*");
        // an artifact of a mapped family that is not listed is not mapped
        assertThat(mappings.resolve(maven("io.vertx", "vertx-new-module", "1.0.0"))).isEmpty();
    }

    @Test
    void localFileIsLoadedAndAMissingOneFails() throws IOException {
        final Path file = Files.writeString(dir.resolve("m.yaml"), "mappings:\n  \"g:a\": \"v:p\"\n");
        assertThat(CpeMappings.load(file.toString(), null, ScanLog.NONE).resolve(maven("g", "a", "1.0"))).isPresent();
        assertThatThrownBy(() -> CpeMappings.load(dir.resolve("missing.yaml").toString(), null, ScanLog.NONE))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("missing.yaml");
    }

    @Test
    void plainHttpIsRejected() {
        assertThatThrownBy(() -> CpeMappings.load("http://example.org/m.yaml", null, ScanLog.NONE)).isInstanceOf(
                IllegalArgumentException.class).hasMessageContaining("HTTPS");
    }

    @Test
    void unreachableUrlFallsBackToTheBundledMappings() {
        final JsonHttpClient http = new JsonHttpClient() {
            @Override
            public java.util.Optional<com.fasterxml.jackson.databind.JsonNode> get(final java.net.URI uri) {
                throw new org.wildfly.cve.scanner.LookupException("down");
            }

            @Override
            public java.util.Optional<String> getText(final java.net.URI uri) {
                throw new org.wildfly.cve.scanner.LookupException("down");
            }

            @Override
            public com.fasterxml.jackson.databind.JsonNode post(final java.net.URI uri,
                    final com.fasterxml.jackson.databind.JsonNode body) {
                throw new UnsupportedOperationException();
            }
        };
        assertThat(CpeMappings.load("https://example.org/m.yaml", http, ScanLog.NONE).isEmpty()).isFalse();
    }
}
