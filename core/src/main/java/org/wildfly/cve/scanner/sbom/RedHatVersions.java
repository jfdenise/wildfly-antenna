/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.sbom;

import java.util.regex.Pattern;

/**
 * Recognizes Red Hat rebuilt artifacts by the {@code redhat-NNNNN} qualifier of their version.
 */
public final class RedHatVersions {

    private static final Pattern QUALIFIER = Pattern.compile("[.-]redhat-\\d+", Pattern.CASE_INSENSITIVE);
    private static final Pattern TRAILING_QUALIFIER = Pattern.compile("[.-]redhat-\\d+$");

    private RedHatVersions() {
    }

    /**
     * @param text a version or a package URL, may be {@code null}
     * @return {@code true} if it carries a {@code redhat-NNNNN} qualifier
     */
    public static boolean hasQualifier(final String text) {
        return text != null && QUALIFIER.matcher(text).find();
    }

    /**
     * Removes the trailing Red Hat qualifier, which upstream databases do not know:
     * {@code 2.18.11.redhat-00001} becomes {@code 2.18.11} and {@code 8.1.1.GA-redhat-00052} becomes
     * {@code 8.1.1.GA}.
     *
     * @param version a version
     * @return the upstream version
     */
    public static String upstream(final String version) {
        return version == null ? "" : TRAILING_QUALIFIER.matcher(version).replaceFirst("");
    }
}
