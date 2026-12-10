/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

/**
 * Method used to compute a rating score.
 */
public enum ScoringMethod {
    CVSS_V3,
    CVSS_V31,
    CVSS_V4,
    OTHER;

    /**
     * Detects the scoring method from a CVSS vector string such as {@code CVSS:3.1/AV:N/...}.
     *
     * @param vector the vector, may be {@code null}
     * @return the method, {@link #OTHER} if the vector is not a recognized CVSS 3.x or 4.x vector
     */
    public static ScoringMethod fromVector(final String vector) {
        if (vector == null) {
            return OTHER;
        }
        if (vector.startsWith("CVSS:3.1")) {
            return CVSS_V31;
        }
        if (vector.startsWith("CVSS:3.0")) {
            return CVSS_V3;
        }
        if (vector.startsWith("CVSS:4.")) {
            return CVSS_V4;
        }
        return OTHER;
    }
}
