/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.manifest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.wildfly.channel.ChannelManifest;
import org.wildfly.channel.ManifestRequirement;
import org.wildfly.channel.MavenCoordinate;
import org.wildfly.channel.Stream;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.model.Ecosystem;
import com.fasterxml.jackson.databind.JsonNode;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.diff.VulnerabilityDiff;
import org.wildfly.cve.scanner.engine.CveScanner;
import org.wildfly.cve.scanner.engine.ScanOptions;
import org.wildfly.cve.scanner.http.JsonHttpClient;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.sbom.ScannedSbom;
import org.wildfly.cve.scanner.util.Json;

class ManifestTest {

    private static final MavenCoordinate WILDFLY = new MavenCoordinate("org.wildfly.channels", "wildfly", "42.0.1.Final");
    private static final MavenCoordinate EE = new MavenCoordinate("org.wildfly.channels", "wildfly-ee", "42.0.1.Final");

    @Test
    void parsesCoordinates() {
        assertThat(ManifestResolver.parse("org.wildfly.channels:wildfly:42.0.1.Final")).isEqualTo(WILDFLY);
    }

    @Test
    void versionIsOptional() {
        final MavenCoordinate coordinate = ManifestResolver.parse("org.wildfly.channels:wildfly");
        assertThat(coordinate.getGroupId()).isEqualTo("org.wildfly.channels");
        assertThat(coordinate.getArtifactId()).isEqualTo("wildfly");
        assertThat(coordinate.getVersion()).isNull();
    }

    @Test
    void manifestsWithoutVersionAreResolvedToTheirLatestVersion() {
        final List<MavenCoordinate> loaded = new ArrayList<>();
        final ManifestResolver resolver = new ManifestResolver(coordinate -> {
            loaded.add(coordinate);
            return new ChannelManifest(null, "wildfly", null, List.of(new Stream("a", "b", "1")));
        }, coordinate -> "42.0.1.Final");

        final Map<MavenCoordinate, ChannelManifest> manifests = resolver
                .resolve(List.of(ManifestResolver.parse("org.wildfly.channels:wildfly"), WILDFLY));

        assertThat(manifests.keySet()).containsExactly(WILDFLY);
        assertThat(loaded).containsExactly(WILDFLY);
    }

    @Test
    void rejectsInvalidCoordinates() {
        assertThatThrownBy(() -> ManifestResolver.parse("org.wildfly.channels"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ManifestResolver.parse("a:b:")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ManifestResolver.parse(":b")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ManifestResolver.parse("a:b:c:d")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ManifestResolver.parse(null)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void resolvesRequiredManifestsOnce() {
        final List<MavenCoordinate> loaded = new ArrayList<>();
        final ManifestResolver resolver = new ManifestResolver(coordinate -> {
            loaded.add(coordinate);
            return coordinate.equals(WILDFLY)
                    ? new ChannelManifest(null, "wildfly", null, null,
                            List.of(new ManifestRequirement("org.wildfly.channels:wildfly-ee", EE)),
                            List.of(new Stream("a", "b", "1")))
                    : new ChannelManifest(null, "ee", null, List.of(new Stream("c", "d", "2")));
        }, coordinate -> {
            throw new AssertionError("every version is set");
        });

        final Map<MavenCoordinate, ChannelManifest> manifests = resolver.resolve(List.of(WILDFLY, EE));

        assertThat(manifests.keySet()).containsExactly(WILDFLY, EE);
        assertThat(loaded).containsExactly(WILDFLY, EE);
    }

    @Test
    void streamsBecomeMavenComponents() {
        final ChannelManifest first = new ChannelManifest(null, "first", null,
                List.of(new Stream("io.undertow", "undertow-core", "2.3.26.Final"),
                        new Stream("org.example", "pattern", Pattern.compile(".*"))));
        final ChannelManifest second = new ChannelManifest(null, "second", null,
                List.of(new Stream("io.undertow", "undertow-core", "2.3.26.Final"),
                        new Stream("com.example", "lib", "1.0")));

        final ScannedSbom sbom = ManifestSbom.of(List.of(first, second), ScanLog.NONE);

        assertThat(sbom.components()).extracting(SbomComponent::displayName, SbomComponent::version,
                SbomComponent::ecosystem)
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple("io.undertow:undertow-core", "2.3.26.Final", Ecosystem.MAVEN),
                        org.assertj.core.groups.Tuple.tuple("com.example:lib", "1.0", Ecosystem.MAVEN));
        assertThat(sbom.productCpes().all()).isEmpty();
    }

    @Test
    void streamsAreReducedToTheGivenArtifacts() {
        final ChannelManifest manifest = new ChannelManifest(null, "wildfly", null,
                List.of(new Stream("io.undertow", "undertow-core", "2.3.26.Final"),
                        new Stream("com.example", "lib", "1.0"),
                        new Stream("com.example", "other", "2.0")));

        final ScannedSbom sbom = ManifestSbom.of(List.of(manifest),
                java.util.Set.of("io.undertow:undertow-core", "com.example:other", "com.example:not-in-manifest"),
                ScanLog.NONE);

        assertThat(sbom.components()).extracting(SbomComponent::displayName)
                .containsExactlyInAnyOrder("io.undertow:undertow-core", "com.example:other");
    }

    @Test
    void manifestScannerComputesDiffBetweenTwoManifests() {
        final MavenCoordinate v42_0_0 = new MavenCoordinate("org.wildfly.channels", "wildfly", "42.0.0.Final");
        final MavenCoordinate v42_0_1 = new MavenCoordinate("org.wildfly.channels", "wildfly", "42.0.1.Final");

        final ManifestResolver resolver = new ManifestResolver(coordinate -> {
            if (coordinate.equals(v42_0_0)) {
                return new ChannelManifest(null, "wildfly", null, List.of(new Stream("com.example", "a", "1.0")));
            }
            return new ChannelManifest(null, "wildfly", null, List.of(new Stream("com.example", "a", "2.0")));
        }, MavenCoordinate::getVersion);

        final com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        final CveScanner cveScanner = new CveScanner(ScanOptions.builder().build(), new JsonHttpClient() {
            @Override
            public java.util.Optional<JsonNode> get(final java.net.URI uri) {
                return java.util.Optional.empty();
            }

            @Override
            public JsonNode post(final java.net.URI uri, final JsonNode body) {
                return mapper.createObjectNode();
            }
        }, ResponseCache.disabled());

        final ManifestScanner scanner = new ManifestScanner(cveScanner, resolver, ScanLog.NONE);
        final VulnerabilityDiff diff = scanner.diff(
                List.of("org.wildfly.channels:wildfly:42.0.0.Final"),
                List.of("org.wildfly.channels:wildfly:42.0.1.Final"));

        assertThat(diff).isNotNull();
        assertThat(diff.isEmpty()).isTrue();
    }
}
