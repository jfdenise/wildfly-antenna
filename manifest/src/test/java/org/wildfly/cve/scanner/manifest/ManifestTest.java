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
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.sbom.ScannedSbom;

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
}
