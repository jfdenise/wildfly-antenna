/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.engine;

import java.util.List;
import java.util.Map;

import org.wildfly.cve.scanner.redhat.VexDocument;

/**
 * What Red Hat security data says about the candidate CVEs of a scan.
 *
 * @param cvesByPackage the CVEs Red Hat tracks, indexed by package name
 * @param vexByCve the VEX documents, indexed by CVE
 */
record RedHatFindings(Map<String, List<String>> cvesByPackage, Map<String, VexDocument> vexByCve) {

    List<String> cvesFor(final String packageName) {
        return cvesByPackage.getOrDefault(packageName, List.of());
    }
}
