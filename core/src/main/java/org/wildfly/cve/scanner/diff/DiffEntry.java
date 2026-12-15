/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.diff;

import org.wildfly.cve.scanner.model.VulnerabilityRecord;

/**
 * An entry in a vulnerability diff between two scans.
 *
 * @param status the diff status (fixed, introduced, or unresolved)
 * @param component the component name (e.g. {@code groupId:artifactId})
 * @param baselineVersion the version in the baseline scan, or {@code "-"} if absent
 * @param targetVersion the version in the target scan, or {@code "-"} if absent
 * @param shadedIn the component this copy is nested in, or {@code "-"} if top-level
 * @param vulnerability the vulnerability record
 * @param fixedVersion the version fixing the vulnerability if known, or {@code null}
 */
public record DiffEntry(DiffStatus status, String component, String baselineVersion, String targetVersion,
        String shadedIn, VulnerabilityRecord vulnerability, String fixedVersion) {

    /**
     * The version shown for the side of a diff made of channel manifests when they have no stream for the artifact of
     * the finding.
     */
    public static final String NOT_IN_MANIFEST = "not in manifest";

    public DiffEntry {
        baselineVersion = (baselineVersion == null || baselineVersion.isEmpty()) ? "-" : baselineVersion;
        targetVersion = (targetVersion == null || targetVersion.isEmpty()) ? "-" : targetVersion;
        shadedIn = (shadedIn == null || shadedIn.isEmpty()) ? "-" : shadedIn;
    }

    /**
     * @return {@code true} if this finding affects a nested or shaded component copy
     */
    public boolean shaded() {
        return !"-".equals(shadedIn);
    }

    /**
     * @return {@code true} if a manifest side has no stream for the artifact of the entry
     */
    public boolean notInManifest() {
        return NOT_IN_MANIFEST.equals(baselineVersion) || NOT_IN_MANIFEST.equals(targetVersion);
    }
}
