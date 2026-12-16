/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.engine;

import java.util.List;
import java.util.Map;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;

import org.wildfly.cve.scanner.model.Owner;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;
import org.wildfly.cve.scanner.platform.PlatformDetection;
import org.wildfly.cve.scanner.platform.PlatformRules;

/**
 * The outcome of a scan.
 *
 * @param totalComponents the number of components scanned
 * @param downstreamComponents the number of components checked against Red Hat security data as well as OSV.dev
 * @param vulnerabilities the vulnerabilities found, in discovery order
 * @param affectedComponents the components affected by at least one vulnerability, in SBOM order, then the JVM
 * @param jvm the JVM that was scanned, which is not a component of the SBOM, {@code null} if none was
 * @param allComponents all the components scanned, nested ones included
 * @param deployments the names of the deployments of the scanned SBOM (its {@code application} components), for an
 *        installation the names of their files
 */
public record ScanResult(int totalComponents, int downstreamComponents, List<VulnerabilityRecord> vulnerabilities,
        List<SbomComponent> affectedComponents, SbomComponent jvm, List<SbomComponent> allComponents,
        List<String> deployments) {

    public ScanResult {
        allComponents = allComponents == null ? List.of() : List.copyOf(allComponents);
        deployments = deployments == null ? List.of() : List.copyOf(deployments);
    }

    /**
     * A scan that does not tell its deployments.
     */
    public ScanResult(final int totalComponents, final int downstreamComponents,
            final List<VulnerabilityRecord> vulnerabilities, final List<SbomComponent> affectedComponents,
            final SbomComponent jvm, final List<SbomComponent> allComponents) {
        this(totalComponents, downstreamComponents, vulnerabilities, affectedComponents, jvm, allComponents, List.of());
    }

    /**
     * A scan with a scanned JVM.
     */
    public ScanResult(final int totalComponents, final int downstreamComponents,
            final List<VulnerabilityRecord> vulnerabilities, final List<SbomComponent> affectedComponents,
            final SbomComponent jvm) {
        this(totalComponents, downstreamComponents, vulnerabilities, affectedComponents, jvm, List.of());
    }

    /**
     * A scan that did not scan a JVM.
     */
    public ScanResult(final int totalComponents, final int downstreamComponents,
            final List<VulnerabilityRecord> vulnerabilities, final List<SbomComponent> affectedComponents) {
        this(totalComponents, downstreamComponents, vulnerabilities, affectedComponents, null, List.of());
    }

    /**
     * @return {@code true} if the scanned SBOM has an application (a deployment, or components packaged with the
     *         server): its findings then have different owners, who do not fix them the same way
     */
    public boolean hasApplication() {
        return java.util.stream.Stream.concat(allComponents.stream(), affectedComponents.stream())
                .anyMatch(c -> c.owner().type() == Owner.Type.APPLICATION);
    }

    /**
     * @return the Jakarta EE platform the scanned components belong to, detected with the bundled rules
     */
    public PlatformDetection platform() {
        return PlatformDetection.detect(allComponents, PlatformRules.bundled());
    }

    /**
     * @return the ids of the vulnerabilities affecting each component, indexed by the bom-ref of the component
     */
    public Map<String, SortedSet<String>> vulnerabilityIdsByComponent() {
        final Map<String, SortedSet<String>> ids = new TreeMap<>();
        for (VulnerabilityRecord vulnerability : vulnerabilities) {
            vulnerability.affected()
                    .forEach(a -> ids.computeIfAbsent(a.bomRef(), k -> new TreeSet<>()).add(vulnerability.id()));
        }
        return ids;
    }
}
