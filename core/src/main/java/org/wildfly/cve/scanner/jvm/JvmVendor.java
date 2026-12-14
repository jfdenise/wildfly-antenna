/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.jvm;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * The vendors of OpenJDK builds that can be scanned. The community builds share the vulnerabilities of the OpenJDK
 * source they are built from, the Red Hat build has its own.
 */
public enum JvmVendor {
    TEMURIN("temurin", "adoptium", "adoptopenjdk"),
    OPENJDK("openjdk"),
    ORACLE("oracle"),
    ZULU("zulu", "azul"),
    CORRETTO("corretto", "amazon"),
    MICROSOFT("microsoft"),
    LIBERICA("liberica", "bellsoft"),
    SAPMACHINE("sapmachine", "sap se"),
    REDHAT("redhat", "red hat");

    private final String id;
    private final List<String> javaVendors;

    /**
     * @param id the value of {@code --jvm}
     * @param javaVendors fragments of the {@code java.vendor} property identifying the vendor, lower case
     */
    JvmVendor(final String id, final String... javaVendors) {
        this.id = id;
        final List<String> fragments = new java.util.ArrayList<>(List.of(javaVendors));
        fragments.add(id);
        this.javaVendors = List.copyOf(fragments);
    }

    /**
     * @return the name of the vendor in {@code --jvm}
     */
    public String id() {
        return id;
    }

    /**
     * @return {@code true} for the Red Hat build of OpenJDK, which is not a community build
     */
    public boolean redHat() {
        return this == REDHAT;
    }

    /**
     * @return the names accepted by {@code --jvm}, in the order they are documented
     */
    public static List<String> ids() {
        return Arrays.stream(values()).map(JvmVendor::id).toList();
    }

    /**
     * @param id the name of a vendor in {@code --jvm}, case insensitive. {@code adoptium} is accepted for Temurin.
     * @return the vendor, empty if the name is unknown
     */
    public static Optional<JvmVendor> fromId(final String id) {
        final String lower = id.trim().toLowerCase(Locale.ROOT);
        if (lower.equals("adoptium")) {
            return Optional.of(TEMURIN);
        }
        return Arrays.stream(values()).filter(v -> v.id.equals(lower)).findFirst();
    }

    /**
     * @param javaVendor the {@code java.vendor} property of a JVM, {@code Eclipse Adoptium} for Temurin
     * @return the vendor, empty if it is not one of the known ones
     */
    public static Optional<JvmVendor> fromJavaVendor(final String javaVendor) {
        if (javaVendor == null) {
            return Optional.empty();
        }
        final String lower = javaVendor.toLowerCase(Locale.ROOT);
        // Eclipse Adoptium builds are Temurin, only the vendor named Eclipse is as generic as OpenJDK itself
        if (lower.contains("eclipse")) {
            return Optional.of(TEMURIN);
        }
        return Arrays.stream(values()).filter(v -> v.javaVendors.stream().anyMatch(lower::contains)).findFirst();
    }
}
