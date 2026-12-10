/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.sbom;

/**
 * Which components of an SBOM are checked against Red Hat security data using the product CPE.
 */
public enum CpeScope {
    /**
     * Only the Red Hat builds. The other components are upstream and only checked against OSV.dev.
     */
    REDHAT_BUILT,
    /**
     * Every component.
     */
    ALL;

    /**
     * @param value {@code redhat-built} or {@code all}, case insensitive
     * @return the scope
     * @throws IllegalArgumentException if the value is not a scope
     */
    public static CpeScope parse(final String value) {
        switch (value.trim().toLowerCase(java.util.Locale.ROOT)) {
            case "redhat-built":
                return REDHAT_BUILT;
            case "all":
                return ALL;
            default:
                throw new IllegalArgumentException("Unknown CPE scope '" + value + "', expected redhat-built or all");
        }
    }
}
