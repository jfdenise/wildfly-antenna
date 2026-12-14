/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.jvm;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.wildfly.cve.scanner.ScanLog;

class JvmSpecTest {

    @Test
    void parsesVendorAndVersion() {
        final JvmSpec spec = JvmSpec.parse("temurin:21.0.7");
        assertThat(spec.vendor()).isEqualTo(JvmVendor.TEMURIN);
        assertThat(spec.version()).isEqualTo("21.0.7");
        assertThat(spec.feature()).isEqualTo(21);
        assertThat(spec.display()).isEqualTo("temurin:21.0.7");
    }

    @Test
    void vendorIsCaseInsensitiveAndAdoptiumIsTemurin() {
        assertThat(JvmSpec.parse("TEMURIN:11.0.31").vendor()).isEqualTo(JvmVendor.TEMURIN);
        assertThat(JvmSpec.parse("adoptium:17.0.16").vendor()).isEqualTo(JvmVendor.TEMURIN);
    }

    @Test
    void invalidValuesListWhatIsAccepted() {
        for (String value : new String[] { "java21", "acme:21.0.7", "temurin:lts", "temurin:", ":21", "", "temurin:21.0.x" }) {
            assertThatThrownBy(() -> JvmSpec.parse(value))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Invalid --jvm value '" + value + "'")
                    .hasMessageContaining("temurin, redhat")
                    .hasMessageContaining("--jvm temurin:21.0.7");
        }
        assertThatThrownBy(() -> JvmSpec.parse(null)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void mapsTheVendorOfTheRunningJvm() {
        final List<String> warnings = new ArrayList<>();
        assertThat(JvmSpec.of("Eclipse Adoptium", "21.0.7", log(warnings)).get().vendor()).isEqualTo(JvmVendor.TEMURIN);
        assertThat(JvmSpec.of("Red Hat, Inc.", "21.0.13.1.2", log(warnings)).get().vendor()).isEqualTo(JvmVendor.REDHAT);
        assertThat(warnings).isEmpty();
    }

    @Test
    void theRedHatBuildNeedsTheFullVersionOfItsPackage() {
        final JvmSpec spec = JvmSpec.parse("redhat:21.0.13.1.2");
        assertThat(spec.feature()).isEqualTo(21);
        assertThat(spec.display()).isEqualTo("redhat:21.0.13.1.2");
        assertThat(JvmSpec.parse("redhat:25.0.3.0.9").feature()).isEqualTo(25);
        // the build of the package is kept for the comparison
        assertThat(JvmSpec.parse("redhat:21.0.13.1.2-1.0").version()).isEqualTo("21.0.13.1.2-1.0");
        assertThat(JvmSpec.parse("redhat:21.0.13.1.2-1.0").parsed()).isEqualTo(spec.parsed());

        for (String value : new String[] { "redhat:21", "redhat:21.0.13", "redhat:21.0.13.1", "redhat:21.0.13.1.2.3" }) {
            assertThatThrownBy(() -> JvmSpec.parse(value))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Invalid --jvm value '" + value + "'")
                    .hasMessageContaining("full version of its package")
                    .hasMessageContaining("rpm -q java-21-openjdk")
                    .hasMessageContaining("--jvm redhat:21.0.13.1.2");
        }
    }

    @Test
    void theRedHatBuildBefore21IsNotScanned() {
        for (String value : new String[] { "redhat:17.0.17.0.10", "redhat:11.0.29.0.7", "redhat:8u452" }) {
            assertThatThrownBy(() -> JvmSpec.parse(value))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Invalid --jvm value '" + value + "'")
                    .hasMessageContaining("21 and later");
        }
    }

    @Test
    void aRunningRedHatJvmWithoutThePackageVersionIsNotScannedWithAWarning() {
        final List<String> warnings = new ArrayList<>();
        // java.version is the one of the source: 21.0.13, not 21.0.13.1.2
        assertThat(JvmSpec.of("Red Hat, Inc.", "21.0.13", log(warnings))).isEmpty();
        assertThat(JvmSpec.of("Red Hat, Inc.", "17.0.16", log(warnings))).isEmpty();
        assertThat(warnings).hasSize(2).allSatisfy(w -> assertThat(w).contains("not scanned").contains("--jvm redhat:"));
    }

    @Test
    void aRunningJvmOfAnotherVendorIsNotScannedWithAWarning() {
        final List<String> warnings = new ArrayList<>();
        for (String vendor : new String[] { "Acme Corp", "Oracle Corporation", "Azul Systems, Inc.", "Amazon.com Inc." }) {
            assertThat(JvmSpec.of(vendor, "21.0.7", log(warnings))).as(vendor).isEmpty();
        }
        assertThat(warnings).hasSize(4).allSatisfy(w -> assertThat(w).contains("not scanned").contains("not supported"));
    }

    @Test
    void theOtherVendorsAreNotAcceptedByTheOption() {
        for (String value : new String[] { "oracle:21.0.7", "openjdk:21.0.7", "zulu:21.0.7", "corretto:21.0.7" }) {
            assertThatThrownBy(() -> JvmSpec.parse(value))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Invalid --jvm value '" + value + "'")
                    .hasMessageContaining("temurin, redhat");
        }
    }

    @Test
    void semeruOpenJ9AndGraalVmAreNotAcceptedVendors() {
        for (String value : new String[] { "semeru:21.0.7", "openj9:17.0.16", "IBM:21.0.7", "graalvm:21.0.7" }) {
            assertThatThrownBy(() -> JvmSpec.parse(value))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Invalid --jvm value '" + value + "'")
                    .hasMessageContaining("Semeru").hasMessageContaining("not supported")
                    .hasMessageContaining("temurin, redhat");
        }
    }

    @Test
    void anOpenJ9OrGraalVmRunningJvmIsNotScannedWithAWarning() {
        final List<String> warnings = new ArrayList<>();
        assertThat(JvmSpec.of("IBM Corporation", "Eclipse OpenJ9 VM", "21.0.7", log(warnings))).isEmpty();
        assertThat(JvmSpec.of("Oracle Corporation", "OpenJDK 64-Bit Server VM Oracle GraalVM 21.0.7", "21.0.7",
                log(warnings))).isEmpty();
        assertThat(warnings).hasSize(2).allSatisfy(w -> assertThat(w).contains("not scanned").contains("OpenJ9"));
        // HotSpot is still scanned
        assertThat(JvmSpec.of("Eclipse Adoptium", "OpenJDK 64-Bit Server VM", "21.0.7", log(warnings))).isPresent();
    }

    @Test
    void anUnreadableVersionIsNotScanned() {
        final List<String> warnings = new ArrayList<>();
        assertThat(JvmSpec.of("Eclipse Adoptium", "banana", log(warnings))).isEmpty();
        assertThat(warnings).singleElement().asString().contains("banana");
    }

    private static ScanLog log(final List<String> warnings) {
        return new ScanLog() {
            @Override
            public void info(final String message) {
            }

            @Override
            public void warn(final String message) {
                warnings.add(message);
            }

            @Override
            public void debug(final String message) {
            }
        };
    }
}
