/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

/**
 * Package ecosystem of an SBOM component, derived from its package URL type.
 */
public enum Ecosystem {
    MAVEN,
    NPM,
    OTHER;

    /**
     * @param purlType the type segment of a package URL, e.g. {@code maven}
     * @return the matching ecosystem, {@link #OTHER} if it is not scanned
     */
    public static Ecosystem fromPurlType(final String purlType) {
        if ("maven".equals(purlType)) {
            return MAVEN;
        }
        if ("npm".equals(purlType)) {
            return NPM;
        }
        return OTHER;
    }
}
