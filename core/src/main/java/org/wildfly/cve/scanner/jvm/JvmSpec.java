/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.jvm;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.redhat.OpenJdkVex;

/**
 * The JVM to scan: an OpenJDK based build, given by its vendor and its version.
 *
 * @param vendor the vendor
 * @param version the version as given, such as {@code 21.0.7} or {@code 8u452}
 * @param parsed the version, parsed
 */
public record JvmSpec(JvmVendor vendor, String version, JvmVersion parsed) {

    /** The numbers of the version of a Red Hat build of OpenJDK: {@code 21.0.13.1.2}. */
    private static final int RED_HAT_SEGMENTS = 5;

    /** Runtimes whose vulnerabilities are not in the OpenJDK advisories: OpenJ9 (IBM Semeru) and GraalVM. */
    private static final List<String> UNSUPPORTED = List.of("semeru", "openj9", "ibm", "graalvm");

    private static final String USAGE = "Expected VENDOR:VERSION.\n"
            + "  VENDOR  one of: " + String.join(", ", JvmVendor.ids()) + "\n"
            + "  VERSION the output of 'java -version', e.g. 21.0.7, 17.0.16, 11.0.31, 8u452, 25\n"
            + "          for redhat the version of the package, e.g. 21.0.13.1.2 or 21.0.13.1.2-1.0 with the build\n"
            + "Examples: --jvm temurin:21.0.7   --jvm redhat:21.0.13.1.2   --jvm temurin:17.0.16";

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
        if (UNSUPPORTED.contains(value.substring(0, colon).trim().toLowerCase(Locale.ROOT))) {
            throw new IllegalArgumentException("Invalid --jvm value '" + value + "'. IBM Semeru Runtimes, OpenJ9 and "
                    + "GraalVM are not supported: their vulnerabilities are not in the OpenJDK advisories.\n" + USAGE);
        }
        final Optional<JvmVendor> vendor = JvmVendor.fromId(value.substring(0, colon));
        final String version = value.substring(colon + 1).trim();
        final Optional<JvmVersion> parsed = JvmVersion.parse(version);
        if (vendor.isEmpty() || parsed.isEmpty()) {
            throw new IllegalArgumentException(invalid);
        }
        final JvmSpec spec = new JvmSpec(vendor.get(), version, parsed.get());
        final Optional<String> problem = spec.redHatProblem();
        if (problem.isPresent()) {
            throw new IllegalArgumentException("Invalid --jvm value '" + value + "'. " + problem.get() + "\n" + USAGE);
        }
        return spec;
    }

    /**
     * The Red Hat build of OpenJDK is scanned from the builds fixing the vulnerabilities, which are compared with the
     * version of the build exactly, so only the full version of the package is accepted. Releases before 21 are not
     * scanned.
     *
     * @return why the JVM cannot be scanned if it is a Red Hat build and its version does not allow it, empty
     *         otherwise
     */
    public Optional<String> redHatProblem() {
        if (!vendor.redHat()) {
            return Optional.empty();
        }
        if (feature() < OpenJdkVex.FIRST_RELEASE) {
            return Optional.of("Only the Red Hat build of OpenJDK " + OpenJdkVex.FIRST_RELEASE
                    + " and later is scanned, not " + feature() + ".");
        }
        if (parsed.size() != RED_HAT_SEGMENTS) {
            return Optional.of("The Red Hat build of OpenJDK needs the full version of its package, " + RED_HAT_SEGMENTS
                    + " numbers, not '" + version + "' ('java -version' does not show it, "
                    + "see 'rpm -q java-" + feature() + "-openjdk').");
        }
        return Optional.empty();
    }

    /**
     * The JVM running the scanner, from its {@code java.vendor} and {@code java.version} properties. Only Temurin and
     * the Red Hat build are scanned, the other vendors are not.
     *
     * @param log receives the warning
     * @return the JVM, empty, after a warning, if its vendor is not supported or its version cannot be read
     */
    public static Optional<JvmSpec> running(final ScanLog log) {
        return of(System.getProperty("java.vendor"), System.getProperty("java.vm.name"),
                System.getProperty("java.version"), log);
    }

    static Optional<JvmSpec> of(final String javaVendor, final String javaVersion, final ScanLog log) {
        return of(javaVendor, null, javaVersion, log);
    }

    static Optional<JvmSpec> of(final String javaVendor, final String vmName, final String javaVersion,
            final ScanLog log) {
        final String runtime = ((javaVendor == null ? "" : javaVendor) + " " + (vmName == null ? "" : vmName))
                .toLowerCase(Locale.ROOT);
        if (UNSUPPORTED.stream().anyMatch(runtime::contains)) {
            log.warn("The JVM is not scanned: " + (vmName == null ? javaVendor : vmName + " (" + javaVendor + ")")
                    + " is IBM Semeru, OpenJ9 or GraalVM, whose vulnerabilities are not in the OpenJDK advisories");
            return Optional.empty();
        }
        final Optional<JvmVersion> parsed = JvmVersion.parse(javaVersion);
        if (parsed.isEmpty()) {
            log.warn("The JVM is not scanned: its version '" + javaVersion + "' is not an OpenJDK version, use --jvm");
            return Optional.empty();
        }
        final Optional<JvmVendor> vendor = JvmVendor.fromJavaVendor(javaVendor);
        if (vendor.isEmpty()) {
            log.warn("The JVM is not scanned: its vendor '" + javaVendor + "' is not supported, only Eclipse Temurin and "
                    + "the Red Hat build of OpenJDK are");
            return Optional.empty();
        }
        final JvmSpec spec = new JvmSpec(vendor.get(), javaVersion.trim(), parsed.get());
        final Optional<String> problem = spec.redHatProblem();
        if (problem.isPresent()) {
            // java.version is the version of the source, the one of the package is needed
            log.warn("The JVM is not scanned: " + problem.get() + " Use --jvm redhat:<version of the package>.");
            return Optional.empty();
        }
        return Optional.of(spec);
    }

    /**
     * @return the feature release, {@code 21} for {@code 21.0.7}
     */
    public int feature() {
        return parsed.feature();
    }

    /**
     * @return the build the version gives, {@code 2} for {@code 21.0.13.1+2-LTS}, {@code null} if it gives none
     */
    public Integer build() {
        final java.util.regex.Matcher matcher = java.util.regex.Pattern.compile("\\+(\\d+)").matcher(version);
        return matcher.find() ? Integer.valueOf(matcher.group(1)) : null;
    }

    /**
     * @return {@code vendor:version}
     */
    public String display() {
        return vendor.id() + ":" + version;
    }
}
