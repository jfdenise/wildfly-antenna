/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.manifest;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import org.jboss.galleon.universe.maven.MavenArtifact;
import org.jboss.galleon.universe.maven.repo.MavenRepoManager;
import org.wildfly.channel.ChannelManifest;
import org.wildfly.channel.ChannelManifestMapper;
import org.wildfly.channel.ManifestRequirement;
import org.wildfly.channel.MavenCoordinate;
import org.wildfly.glow.maven.MavenResolver;

/**
 * Resolves channel manifests from Maven, and the manifests they require.
 */
public final class ManifestResolver {

    private final Function<MavenCoordinate, ChannelManifest> loader;
    private final Function<MavenCoordinate, String> latestVersion;

    /**
     * @param loader loads the manifest of the given coordinates, throwing {@link IllegalArgumentException} if it cannot
     * @param latestVersion finds the latest final version of the manifest of the given coordinates, whose version is
     *        not set, throwing {@link IllegalArgumentException} if there is none
     */
    public ManifestResolver(final Function<MavenCoordinate, ChannelManifest> loader,
            final Function<MavenCoordinate, String> latestVersion) {
        this.loader = loader;
        this.latestVersion = latestVersion;
    }

    /**
     * Creates a resolver reaching the Maven repositories configured for WildFly Glow: the Maven settings of the user
     * if any, else Maven Central, the Red Hat GA, JBoss and Spring repositories. The local Maven repository is used as a
     * cache.
     *
     * @return the resolver
     */
    public static ManifestResolver maven() {
        final MavenRepoManager maven;
        try {
            maven = MavenResolver.newMavenResolver();
        } catch (Exception e) {
            throw new IllegalArgumentException("Cannot create the Maven resolver: " + e.getMessage(), e);
        }
        return new ManifestResolver(coordinate -> load(maven, coordinate), coordinate -> latest(maven, coordinate));
    }

    private static String latest(final MavenRepoManager maven, final MavenCoordinate coordinate) {
        final MavenArtifact artifact = new MavenArtifact().setGroupId(coordinate.getGroupId())
                .setArtifactId(coordinate.getArtifactId()).setExtension(ChannelManifest.EXTENSION)
                .setClassifier(ChannelManifest.CLASSIFIER).setVersionRange("[0,)");
        try {
            return maven.getLatestFinalVersion(artifact);
        } catch (Exception e) {
            throw new IllegalArgumentException("Cannot find the latest version of the manifest "
                    + coordinate.getGroupId() + ":" + coordinate.getArtifactId() + ": " + e.getMessage(), e);
        }
    }

    private static ChannelManifest load(final MavenRepoManager maven, final MavenCoordinate coordinate) {
        final MavenArtifact artifact = new MavenArtifact().setGroupId(coordinate.getGroupId())
                .setArtifactId(coordinate.getArtifactId()).setVersion(coordinate.getVersion())
                .setExtension(ChannelManifest.EXTENSION).setClassifier(ChannelManifest.CLASSIFIER);
        try {
            maven.resolve(artifact);
            final Path file = artifact.getPath();
            return ChannelManifestMapper.fromString(Files.readString(file));
        } catch (Exception e) {
            throw new IllegalArgumentException("Cannot resolve the manifest " + coordinate + ": " + e.getMessage(), e);
        }
    }

    /**
     * Parses {@code groupId:artifactId[:version]}.
     *
     * @param gav the coordinates of a manifest
     * @return the coordinates, without version if there is none: the latest final version is then wanted
     * @throws IllegalArgumentException if it is not made of a group id, an artifact id and an optional version
     */
    public static MavenCoordinate parse(final String gav) {
        final String[] parts = gav == null ? new String[0] : gav.trim().split(":", -1);
        if (parts.length < 2 || parts.length > 3 || parts[0].isEmpty() || parts[1].isEmpty()
                || (parts.length == 3 && parts[2].isEmpty())) {
            throw new IllegalArgumentException("Invalid manifest '" + gav + "', expected groupId:artifactId[:version]");
        }
        return new MavenCoordinate(parts[0], parts[1], parts.length == 3 ? parts[2] : null);
    }

    /**
     * Resolves the manifests and, recursively, the ones they require (a WildFly manifest requires the manifest of its
     * EE dependencies). A manifest is only loaded once, whoever requires it. A manifest without version is resolved to
     * its latest final version (no Alpha, Beta, CR or SNAPSHOT).
     *
     * @param coordinates the coordinates of the manifests
     * @return the manifests, each followed by the ones it requires, indexed by their coordinates, whose version is
     *         always set
     */
    public Map<MavenCoordinate, ChannelManifest> resolve(final List<MavenCoordinate> coordinates) {
        final Map<MavenCoordinate, ChannelManifest> manifests = new LinkedHashMap<>();
        coordinates.forEach(c -> resolve(c, manifests));
        return manifests;
    }

    private void resolve(final MavenCoordinate requested, final Map<MavenCoordinate, ChannelManifest> manifests) {
        final MavenCoordinate coordinate = requested.getVersion() == null || requested.getVersion().isEmpty()
                ? new MavenCoordinate(requested.getGroupId(), requested.getArtifactId(), latestVersion.apply(requested))
                : requested;
        if (manifests.containsKey(coordinate)) {
            return;
        }
        final ChannelManifest manifest = loader.apply(coordinate);
        manifests.put(coordinate, manifest);
        final List<MavenCoordinate> required = new ArrayList<>();
        for (ManifestRequirement requirement : manifest.getManifestRequirements()) {
            if (requirement.getMavenCoordinate() != null) {
                required.add(requirement.getMavenCoordinate());
            }
        }
        required.forEach(c -> resolve(c, manifests));
    }
}
