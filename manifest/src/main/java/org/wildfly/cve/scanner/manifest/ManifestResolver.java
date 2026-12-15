/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.manifest;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

import org.apache.maven.repository.internal.MavenRepositorySystemUtils;
import org.eclipse.aether.DefaultRepositorySystemSession;
import org.eclipse.aether.RepositorySystem;
import org.eclipse.aether.repository.LocalRepository;
import org.eclipse.aether.supplier.RepositorySystemSupplier;
import org.wildfly.channel.Channel;
import org.wildfly.channel.ChannelManifest;
import org.wildfly.channel.ChannelManifestMapper;
import org.wildfly.channel.ManifestRequirement;
import org.wildfly.channel.MavenCoordinate;
import org.wildfly.channel.maven.VersionResolverFactory;
import org.wildfly.channel.spi.MavenVersionsResolver;
import org.wildfly.channel.version.VersionMatcher;

/**
 * Resolves channel manifests from Maven, and the manifests they require.
 */
public final class ManifestResolver {

    private static final String CENTRAL_URL = "https://repo1.maven.org/maven2/";
    /** Versions that are not final: Alpha, Beta, Milestone, CR, RC and SNAPSHOT. */
    private static final Pattern NOT_FINAL = Pattern
            .compile("(?i)[.-](alpha|beta|m|cr|rc|snapshot)\\d*([.-]|$)");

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
     * Creates a resolver reaching Maven Central. The local Maven repository ({@code ~/.m2/repository}) is used as a
     * cache.
     *
     * @return the resolver
     */
    public static ManifestResolver maven() {
        final RepositorySystem system = new RepositorySystemSupplier().get();
        final DefaultRepositorySystemSession session = MavenRepositorySystemUtils.newSession();
        session.setLocalRepositoryManager(system.newLocalRepositoryManager(session,
                new LocalRepository(Path.of(System.getProperty("user.home"), ".m2", "repository").toFile())));
        final Channel channel = new Channel.Builder().addRepository("central", CENTRAL_URL).build();
        final MavenVersionsResolver maven = new VersionResolverFactory(system, session).create(channel);
        return new ManifestResolver(coordinate -> load(maven, coordinate), coordinate -> latest(maven, coordinate));
    }

    private static String latest(final MavenVersionsResolver maven, final MavenCoordinate coordinate) {
        try {
            final Set<String> finals = new HashSet<>();
            for (String version : maven.getAllVersions(coordinate.getGroupId(), coordinate.getArtifactId(),
                    ChannelManifest.EXTENSION, ChannelManifest.CLASSIFIER)) {
                if (!NOT_FINAL.matcher(version).find()) {
                    finals.add(version);
                }
            }
            return VersionMatcher.getLatestVersion(finals).orElseThrow(
                    () -> new IllegalArgumentException("no final version"));
        } catch (Exception e) {
            throw new IllegalArgumentException("Cannot find the latest version of the manifest "
                    + coordinate.getGroupId() + ":" + coordinate.getArtifactId() + ": " + e.getMessage(), e);
        }
    }

    private static ChannelManifest load(final MavenVersionsResolver maven, final MavenCoordinate coordinate) {
        try {
            final File file = maven.resolveArtifact(coordinate.getGroupId(), coordinate.getArtifactId(),
                    ChannelManifest.EXTENSION, ChannelManifest.CLASSIFIER, coordinate.getVersion());
            return ChannelManifestMapper.fromString(Files.readString(file.toPath()));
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
