/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.redhat;

import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.stream.Collectors;

import org.wildfly.cve.scanner.model.Analysis;
import org.wildfly.cve.scanner.model.AnalysisState;
import org.wildfly.cve.scanner.model.Justification;
import org.wildfly.cve.scanner.util.Versions;

/**
 * What a VEX document says about one component: the states and advisories of the entries describing it, and the
 * corresponding CycloneDX analysis.
 *
 * @param states the states found, never empty
 * @param advisories the advisories fixing the component
 * @param fixedVersions the versions of the component fixing the vulnerability, in Red Hat builds
 */
public record VexAssessment(Set<VexState> states, SortedSet<String> advisories, List<String> fixedVersions) {

    private static final Set<VexState> SETTLED = EnumSet.of(VexState.FIXED, VexState.NOT_AFFECTED);

    /**
     * Assesses a component from the entries of the document describing it.
     *
     * @param entries the entries, see {@link VexDocument#entriesFor(String, String)}. When empty, the component is
     *        considered affected.
     * @return the assessment
     */
    public static VexAssessment of(final List<VexEntry> entries) {
        final Set<VexState> states = EnumSet.noneOf(VexState.class);
        final SortedSet<String> advisories = new TreeSet<>();
        final SortedSet<String> fixedVersions = new TreeSet<>(Versions::compare);
        for (VexEntry entry : entries) {
            states.add(entry.state());
            if (entry.fixedVersion() != null) {
                fixedVersions.add(entry.fixedVersion());
            }
            if (entry.advisory() != null) {
                advisories.add(entry.advisory());
            }
        }
        if (states.isEmpty()) {
            states.add(VexState.AFFECTED);
        }
        return new VexAssessment(states, advisories, List.copyOf(fixedVersions));
    }

    /**
     * Selects the fixed version relevant to a component: the oldest fixed version newer than the component, that is the
     * version to upgrade to or, when the component is already fixed (a backport), the newest fixed version.
     *
     * @param version the version of the component
     * @return the fixed version, {@code null} if the document does not give one
     */
    public String fixedVersionFor(final String version) {
        for (String fixed : fixedVersions) {
            if (Versions.compare(fixed, version) > 0) {
                return fixed;
            }
        }
        return fixedVersions.isEmpty() ? null : fixedVersions.get(fixedVersions.size() - 1);
    }

    /**
     * @return {@code true} if Red Hat states that the component is fixed or not affected, and nothing else
     */
    public boolean isSettled() {
        return SETTLED.containsAll(states);
    }

    /**
     * @return the CycloneDX analysis corresponding to the states
     */
    public Analysis toAnalysis() {
        final String detail = "Red Hat VEX state: "
                + states.stream().map(VexState::label).sorted().collect(Collectors.joining(", "));
        if (states.contains(VexState.FIXED)) {
            return new Analysis(AnalysisState.RESOLVED, null, detail);
        }
        if (states.contains(VexState.NOT_AFFECTED)) {
            return new Analysis(AnalysisState.NOT_AFFECTED, Justification.CODE_NOT_REACHABLE, detail);
        }
        if (states.contains(VexState.FIX_DEFERRED) || states.contains(VexState.WILL_NOT_FIX)) {
            return new Analysis(AnalysisState.IN_TRIAGE, Justification.REQUIRES_CONFIGURATION, detail);
        }
        return new Analysis(AnalysisState.IN_TRIAGE, null, detail);
    }
}
