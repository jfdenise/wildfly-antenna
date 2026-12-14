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
 * The vendors of OpenJDK builds that can be scanned. The updates and the patches ({@code 21.0.13}, {@code 21.0.13.1})
 * are defined by the OpenJDK project, so Eclipse Temurin and every other build derived from OpenJDK are scanned with
 * the same community data, by their version. The Red Hat build of OpenJDK has its own data: it backports fixes, and
 * its version is the one of its package.
 */
public enum JvmVendor {
    TEMURIN("temurin", "adoptium", "adoptopenjdk"),
    /** Any other build derived from OpenJDK: Oracle OpenJDK, Zulu, Corretto, Microsoft, Liberica, SapMachine, ... */
    OPENJDK("openjdk"),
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
     * @return the vendor, {@link #OPENJDK} if it is not Temurin nor Red Hat
     */
    public static JvmVendor fromJavaVendor(final String javaVendor) {
        if (javaVendor == null) {
            return OPENJDK;
        }
        final String lower = javaVendor.toLowerCase(Locale.ROOT);
        // Eclipse Adoptium builds are Temurin
        if (lower.contains("eclipse")) {
            return TEMURIN;
        }
        return Arrays.stream(values()).filter(v -> v != OPENJDK && v.javaVendors.stream().anyMatch(lower::contains))
                .findFirst().orElse(OPENJDK);
    }
}
