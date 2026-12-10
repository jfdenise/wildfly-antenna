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

import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;

/**
 * The outcome of a scan.
 *
 * @param totalComponents the number of components scanned
 * @param downstreamComponents the number of components checked against Red Hat security data as well as OSV.dev
 * @param vulnerabilities the vulnerabilities found, in discovery order
 * @param affectedComponents the components affected by at least one vulnerability, in SBOM order
 */
public record ScanResult(int totalComponents, int downstreamComponents, List<VulnerabilityRecord> vulnerabilities,
        List<SbomComponent> affectedComponents) {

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
