/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.manifest;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Set;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.wildfly.channel.ChannelManifest;
import org.wildfly.channel.Stream;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.sbom.ScannedSbom;
import org.wildfly.cve.scanner.sbom.SbomReader;

/**
 * Builds the SBOM the scanner works on from the streams of channel manifests. It only lives in memory, it is never
 * written.
 */
public final class ManifestSbom {

    private ManifestSbom() {
    }

    /**
     * One {@code pkg:maven} component per stream with a fixed version. A stream selecting its version with a pattern
     * names no version to scan and is skipped, as is a stream already contributed by a previous manifest.
     *
     * @param manifests the manifests
     * @param log receives the streams skipped
     * @return the SBOM
     */
    public static ScannedSbom of(final Collection<ChannelManifest> manifests, final ScanLog log) {
        return of(manifests, null, log);
    }

    /**
     * Same as {@link #of(Collection, ScanLog)}, keeping only the streams of the given artifacts.
     *
     * @param manifests the manifests
     * @param artifacts the {@code groupId:artifactId} of the streams to keep, {@code null} to keep them all
     * @param log receives the streams skipped
     * @return the SBOM
     */
    public static ScannedSbom of(final Collection<ChannelManifest> manifests, final Set<String> artifacts,
            final ScanLog log) {
        final Bom bom = new Bom();
        final Set<String> purls = new LinkedHashSet<>();
        for (ChannelManifest manifest : manifests) {
            for (Stream stream : manifest.getStreams()) {
                if (stream.getVersion() == null || stream.getVersion().isEmpty()) {
                    log.info("Skipping " + stream.getGroupId() + ":" + stream.getArtifactId()
                            + ", its version is selected by a pattern");
                    continue;
                }
                if (artifacts != null && !artifacts.contains(stream.getGroupId() + ":" + stream.getArtifactId())) {
                    continue;
                }
                final String purl = "pkg:maven/" + stream.getGroupId() + "/" + stream.getArtifactId() + "@"
                        + stream.getVersion();
                if (purls.add(purl)) {
                    final Component component = new Component();
                    component.setType(Component.Type.LIBRARY);
                    component.setBomRef(purl);
                    component.setGroup(stream.getGroupId());
                    component.setName(stream.getArtifactId());
                    component.setVersion(stream.getVersion());
                    component.setPurl(purl);
                    bom.addComponent(component);
                }
            }
        }
        return SbomReader.read(bom);
    }
}
