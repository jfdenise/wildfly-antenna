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
        assertThat(JvmSpec.parse("Corretto:11.0.31").vendor()).isEqualTo(JvmVendor.CORRETTO);
        assertThat(JvmSpec.parse("adoptium:17.0.16").vendor()).isEqualTo(JvmVendor.TEMURIN);
    }

    @Test
    void invalidValuesListWhatIsAccepted() {
        for (String value : new String[] { "java21", "acme:21.0.7", "temurin:lts", "temurin:", ":21", "", "temurin:21.0.x" }) {
            assertThatThrownBy(() -> JvmSpec.parse(value))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Invalid --jvm value '" + value + "'")
                    .hasMessageContaining("temurin, openjdk, oracle, zulu, corretto, microsoft, liberica, sapmachine, redhat")
                    .hasMessageContaining("--jvm temurin:21.0.7");
        }
        assertThatThrownBy(() -> JvmSpec.parse(null)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void mapsTheVendorOfTheRunningJvm() {
        final List<String> warnings = new ArrayList<>();
        assertThat(JvmSpec.of("Eclipse Adoptium", "21.0.7", log(warnings)).get().vendor()).isEqualTo(JvmVendor.TEMURIN);
        assertThat(JvmSpec.of("Red Hat, Inc.", "17.0.16", log(warnings)).get().vendor()).isEqualTo(JvmVendor.REDHAT);
        assertThat(JvmSpec.of("Oracle Corporation", "21.0.7", log(warnings)).get().vendor()).isEqualTo(JvmVendor.ORACLE);
        assertThat(JvmSpec.of("Azul Systems, Inc.", "17.0.16", log(warnings)).get().vendor()).isEqualTo(JvmVendor.ZULU);
        assertThat(JvmSpec.of("Amazon.com Inc.", "11.0.31", log(warnings)).get().vendor()).isEqualTo(JvmVendor.CORRETTO);
        assertThat(JvmSpec.of("Microsoft", "21.0.7", log(warnings)).get().vendor()).isEqualTo(JvmVendor.MICROSOFT);
        assertThat(JvmSpec.of("BellSoft", "21.0.7", log(warnings)).get().vendor()).isEqualTo(JvmVendor.LIBERICA);
        assertThat(JvmSpec.of("SAP SE", "21.0.7", log(warnings)).get().vendor()).isEqualTo(JvmVendor.SAPMACHINE);
        assertThat(warnings).isEmpty();
    }

    @Test
    void anUnknownVendorIsScannedAsOpenJdkWithAWarning() {
        final List<String> warnings = new ArrayList<>();
        final JvmSpec spec = JvmSpec.of("Acme Corp", "21.0.7", log(warnings)).get();
        assertThat(spec.vendor()).isEqualTo(JvmVendor.OPENJDK);
        assertThat(warnings).singleElement().asString().contains("Acme Corp");
    }

    @Test
    void semeruOpenJ9AndGraalVmAreNotAcceptedVendors() {
        for (String value : new String[] { "semeru:21.0.7", "openj9:17.0.16", "IBM:21.0.7", "graalvm:21.0.7" }) {
            assertThatThrownBy(() -> JvmSpec.parse(value))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Invalid --jvm value '" + value + "'")
                    .hasMessageContaining("Semeru").hasMessageContaining("not supported")
                    .hasMessageContaining("temurin, openjdk");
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
