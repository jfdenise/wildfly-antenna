/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

/**
 * A component affected by a vulnerability.
 *
 * @param bomRef the {@code bom-ref} of the component
 * @param version the version of the component
 * @param fixedVersion the version fixing the vulnerability, {@code null} if it is not known. It is the first version
 *        newer than the component fixing the vulnerability or, if the component already contains the fix (which Red
 *        Hat can state for a backport), the version containing the fix.
 */
public record AffectedComponent(String bomRef, String version, String fixedVersion) {

    /**
     * An affected component for which no fix is known.
     *
     * @param bomRef the {@code bom-ref} of the component
     * @param version the version of the component
     */
    public AffectedComponent(final String bomRef, final String version) {
        this(bomRef, version, null);
    }
}
