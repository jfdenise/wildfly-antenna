/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

/**
 * A named source of vulnerability information, e.g. Red Hat, NVD or OSV.
 *
 * @param name the source name
 * @param url the URL describing the vulnerability at this source
 */
public record SourceRef(String name, String url) {
    public static final String RED_HAT = "RED HAT";
    public static final String NVD = "NVD";
    public static final String OSV = "OSV";

    /**
     * @param cve a CVE identifier
     * @return the Red Hat CVE page
     */
    public static SourceRef redHat(final String cve) {
        return new SourceRef(RED_HAT, "https://access.redhat.com/security/cve/" + cve);
    }

    /**
     * @param cve a CVE identifier
     * @return the NVD page of the CVE
     */
    public static SourceRef nvd(final String cve) {
        return new SourceRef(NVD, "https://nvd.nist.gov/vuln/detail/" + cve);
    }

    /**
     * @param osvId an OSV.dev identifier
     * @return the OSV.dev page of the vulnerability
     */
    public static SourceRef osv(final String osvId) {
        return new SourceRef(OSV, "https://osv.dev/vulnerability/" + osvId);
    }
}
