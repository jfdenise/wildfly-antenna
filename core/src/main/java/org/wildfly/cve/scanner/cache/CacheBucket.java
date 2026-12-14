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
    /** Red Hat Security Data package search answer listing the CVEs of a package. */
    REDHAT_PACKAGE("rh_pkg"),
    /** Red Hat CSAF VEX document of a CVE. */
    CSAF_VEX("csaf_vex"),
    /** CISA Known Exploited Vulnerabilities catalog, reduced to the fields used. */
    KEV("kev"),
    /** FIRST EPSS score of a CVE. */
    EPSS("epss"),
    /** Suppressions document fetched from a URL, stored as a JSON string. */
    SUPPRESSIONS("suppressions"),
    /** NVD answer listing the CVEs of a CPE name. */
    NVD("nvd"),
    /** Temurin VDR (OpenJDK vulnerabilities) of a release, reduced to the fields used, and the tag of the latest one. */
    OPENJDK_VDR("openjdk_vdr"),
    /** Red Hat CSAF VEX document of a CVE, reduced to the OpenJDK 21 and later streams, a few KB instead of 1.5 MB. */
    OPENJDK_VEX("openjdk_vex"),
    /** The versions of the Temurin releases of a feature release, from the Adoptium API. */
    OPENJDK_RELEASES("openjdk_releases");

    private final String directory;

    CacheBucket(final String directory) {
        this.directory = directory;
    }

    public String directory() {
        return directory;
    }
}
