/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.jvm;

import java.util.Optional;

import org.wildfly.cve.scanner.ScanLog;

/**
 * The JVM to scan: an OpenJDK based build, given by its vendor and its version.
 *
 * @param vendor the vendor
 * @param version the version as given, such as {@code 21.0.7} or {@code 8u452}
 * @param parsed the version, parsed
 */
public record JvmSpec(JvmVendor vendor, String version, JvmVersion parsed) {

    private static final String USAGE = "Expected VENDOR:VERSION.\n"
            + "  VENDOR  one of: " + String.join(", ", JvmVendor.ids()) + "\n"
            + "  VERSION the output of 'java -version', e.g. 21.0.7, 17.0.16, 11.0.31, 8u452, 25\n"
            + "Examples: --jvm temurin:21.0.7   --jvm redhat:17.0.16   --jvm corretto:11.0.31";

    /**
     * @param value the value of {@code --jvm}, {@code VENDOR:VERSION}
     * @return the JVM
     * @throws IllegalArgumentException with a message listing the accepted values if the value is invalid
     */
    public static JvmSpec parse(final String value) {
        final String invalid = "Invalid --jvm value '" + value + "'. " + USAGE;
        final int colon = value == null ? -1 : value.indexOf(':');
        if (colon <= 0) {
            throw new IllegalArgumentException(invalid);
        }
        final Optional<JvmVendor> vendor = JvmVendor.fromId(value.substring(0, colon));
        final String version = value.substring(colon + 1).trim();
        final Optional<JvmVersion> parsed = JvmVersion.parse(version);
        if (vendor.isEmpty() || parsed.isEmpty()) {
            throw new IllegalArgumentException(invalid);
        }
        return new JvmSpec(vendor.get(), version, parsed.get());
    }

    /**
     * The JVM running the scanner, from its {@code java.vendor} and {@code java.version} properties. A vendor that is
     * not known is scanned as {@code openjdk}, with a warning: the community result does not depend on the vendor.
     *
     * @param log receives the warning
     * @return the JVM, empty, after a warning, if its version cannot be read
     */
    public static Optional<JvmSpec> running(final ScanLog log) {
        return of(System.getProperty("java.vendor"), System.getProperty("java.version"), log);
    }

    static Optional<JvmSpec> of(final String javaVendor, final String javaVersion, final ScanLog log) {
        final Optional<JvmVersion> parsed = JvmVersion.parse(javaVersion);
        if (parsed.isEmpty()) {
            log.warn("The JVM is not scanned: its version '" + javaVersion + "' is not an OpenJDK version, use --jvm");
            return Optional.empty();
        }
        final Optional<JvmVendor> vendor = JvmVendor.fromJavaVendor(javaVendor);
        if (vendor.isEmpty()) {
            log.warn("The vendor of the JVM, '" + javaVendor + "', is not known: scanning it as openjdk");
        }
        return Optional.of(new JvmSpec(vendor.orElse(JvmVendor.OPENJDK), javaVersion.trim(), parsed.get()));
    }

    /**
     * @return the feature release, {@code 21} for {@code 21.0.7}
     */
    public int feature() {
        return parsed.feature();
    }

    /**
     * @return {@code vendor:version}
     */
    public String display() {
        return vendor.id() + ":" + version;
    }
}
