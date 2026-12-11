/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.engine;

import java.util.Map;

import org.wildfly.cve.scanner.redhat.VexDocument;

/**
 * What Red Hat CSAF VEX data says about the candidate CVEs of a scan.
 *
 * @param vexByCve the VEX documents, indexed by CVE
 */
record RedHatFindings(Map<String, VexDocument> vexByCve) {
}
