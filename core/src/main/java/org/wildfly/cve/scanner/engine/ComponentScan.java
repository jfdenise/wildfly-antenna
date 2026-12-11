/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.engine;

import java.util.List;

import org.wildfly.cve.scanner.model.ProductCpe;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.nvd.NvdVulnerability;
import org.wildfly.cve.scanner.osv.OsvVulnerability;

/**
 * A component with the CPE it is checked with, and the vulnerabilities found for it.
 *
 * @param component the component
 * @param cpe the CPE used to look up the component in Red Hat security data, {@code null} for an upstream component
 * @param osvVulnerabilities the vulnerabilities OSV.dev reports for the component
 * @param nvdVulnerabilities the vulnerabilities NVD lists for the CPE of the component, only looked up when OSV.dev
 *        reports none (the NVD fallback)
 */
record ComponentScan(SbomComponent component, ProductCpe cpe, List<OsvVulnerability> osvVulnerabilities,
        List<NvdVulnerability> nvdVulnerabilities) {

    ComponentScan(final SbomComponent component, final ProductCpe cpe, final List<OsvVulnerability> osvVulnerabilities) {
        this(component, cpe, osvVulnerabilities, List.of());
    }

    boolean isDownstream() {
        return cpe != null;
    }
}
