/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.manifest;

import java.util.List;
import java.util.Map;

import org.wildfly.channel.ChannelManifest;
import org.wildfly.channel.MavenCoordinate;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.diff.VulnerabilityDiff;
import org.wildfly.cve.scanner.engine.CveScanner;
import org.wildfly.cve.scanner.engine.ScanResult;
import org.wildfly.cve.scanner.sbom.ScannedSbom;

/**
 * Scans the streams of WildFly channel manifests for known vulnerabilities.
 * <p>
 * The manifests are resolved from Maven, with the manifests they require. Their streams are turned into the components
 * of an in-memory SBOM which is scanned by the {@link CveScanner}: nothing is written.
 */
public final class ManifestScanner {

    private final CveScanner scanner;
    private final ManifestResolver resolver;
    private final ScanLog log;

    /**
     * @param scanner the scanner of the SBOM built from the manifests
     * @param resolver resolves the manifests
     * @param log receives the progress
     */
    public ManifestScanner(final CveScanner scanner, final ManifestResolver resolver, final ScanLog log) {
        this.scanner = scanner;
        this.resolver = resolver;
        this.log = log;
    }

    /**
     * @param manifests the coordinates of the manifests, {@code groupId:artifactId[:version]}, e.g.
     *        {@code org.wildfly.channels:wildfly:42.0.1.Final}. Without version, the latest final one is scanned
     * @return the result of the scan, whose components are the streams of the manifests
     * @throws IllegalArgumentException if a coordinate is invalid or a manifest cannot be resolved
     */
    public ScanResult scan(final List<String> manifests) {
        final List<MavenCoordinate> coordinates = manifests.stream().map(ManifestResolver::parse).toList();
        log.progress("Resolving " + coordinates.size() + " manifests");
        final Map<MavenCoordinate, ChannelManifest> resolved = resolver.resolve(coordinates);
        resolved.forEach((coordinate, manifest) -> log.progress("Manifest " + coordinate.getGroupId() + ":"
                + coordinate.getArtifactId() + ":" + coordinate.getVersion() + ": " + manifest.getStreams().size()
                + " streams"));
        final ScannedSbom sbom = ManifestSbom.of(resolved.values(), log);
        log.progress("Scanning " + sbom.components().size() + " streams of " + resolved.size() + " manifests");
        return scanner.scan(sbom);
    }

    /**
     * Scans two sets of manifests (baseline and target) and computes the vulnerability diff between them.
     *
     * @param baselineManifests the coordinates of the baseline manifests
     * @param targetManifests the coordinates of the target manifests
     * @return the vulnerability diff
     * @throws IllegalArgumentException if a coordinate is invalid or a manifest cannot be resolved
     */
    public VulnerabilityDiff diff(final List<String> baselineManifests, final List<String> targetManifests) {
        log.progress("Scanning baseline manifests: " + String.join(", ", baselineManifests));
        final ScanResult baseline = scan(baselineManifests);
        log.progress("Scanning target manifests: " + String.join(", ", targetManifests));
        final ScanResult target = scan(targetManifests);
        return VulnerabilityDiff.between(baseline, target);
    }
}
