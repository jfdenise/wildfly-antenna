/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.cache;

/**
 * Kind of cached response. Each kind is stored in its own directory, named like in the former Python scanner.
 */
public enum CacheBucket {
    /** OSV.dev batch query result of one package. */
    OSV_QUERY("osv"),
    /** OSV.dev vulnerability document. */
    OSV_VULNERABILITY("osv_vuln"),
    /** Red Hat Security Data: CVEs of a package. */
    REDHAT_PACKAGE("rh_pkg"),
    /** Red Hat CSAF VEX document of a CVE. */
    CSAF_VEX("csaf_vex");

    private final String directory;

    CacheBucket(final String directory) {
        this.directory = directory;
    }

    public String directory() {
        return directory;
    }
}
