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
    void prefixMatchesAFamilyAndTheLongestPrefixWins() throws IOException {
        final CpeMappings mappings = parse("""
                mappings:
                  "org.apache.lucene:lucene-*": "apache:lucene"
                  "org.apache.lucene:lucene-special-*": "apache:special"
                """);
        assertThat(mappings.resolve(maven("org.apache.lucene", "lucene-core", "9.1.0"))).contains(
                "cpe:2.3:a:apache:lucene:9.1.0:*:*:*:*:*:*:*");
        assertThat(mappings.resolve(maven("org.apache.lucene", "lucene-special-x", "9.1.0"))).contains(
                "cpe:2.3:a:apache:special:9.1.0:*:*:*:*:*:*:*");
    }

    @Test
    void exactMappingWinsOverAPrefix() throws IOException {
        final CpeMappings mappings = parse("""
                mappings:
                  "g:a*": "v:prefix"
                  "g:ab": "v:exact"
                """);
        assertThat(mappings.resolve(maven("g", "ab", "1.0"))).contains("cpe:2.3:a:v:exact:1.0:*:*:*:*:*:*:*");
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
    void invalidEntryIsRejected() {
        assertThatThrownBy(() -> parse("mappings:\n  \"g:a\": \"not a cpe\"\n")).isInstanceOf(
                IllegalArgumentException.class).hasMessageContaining("g:a");
        assertThatThrownBy(() -> parse("mappings:\n  \"noColon\": \"v:p\"\n")).isInstanceOf(
                IllegalArgumentException.class);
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
