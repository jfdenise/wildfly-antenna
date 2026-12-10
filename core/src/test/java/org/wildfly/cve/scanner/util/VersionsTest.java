/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.util;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class VersionsTest {

    @Test
    void comparesNumbersNumerically() {
        assertThat(Versions.compare("2.9.0", "2.10.0")).isNegative();
        assertThat(Versions.compare("2.31.0", "2.30.1")).isPositive();
        assertThat(Versions.compare("1.0", "1.0.0")).isZero();
        assertThat(Versions.compare("1.0", "1.0.1")).isNegative();
    }

    @Test
    void ordersQualifiers() {
        assertThat(Versions.compare("1.0.0.Alpha1", "1.0.0.Beta1")).isNegative();
        assertThat(Versions.compare("1.0.0.CR1", "1.0.0.Final")).isNegative();
        assertThat(Versions.compare("1.0.0-SNAPSHOT", "1.0.0.Final")).isNegative();
        assertThat(Versions.compare("1.0.0.Final", "1.0.0")).isZero();
        assertThat(Versions.compare("1.0.0-beta.1", "1.0.0")).isNegative();
    }

    @Test
    void ordersRedHatBuildsAfterTheUpstreamRelease() {
        assertThat(Versions.compare("2.18.11.redhat-00001", "2.18.11")).isPositive();
        assertThat(Versions.compare("2.18.11.redhat-00001", "2.18.11.redhat-00003")).isNegative();
        assertThat(Versions.compare("2.18.11.redhat-00003", "2.18.12")).isNegative();
        assertThat(Versions.compare("4.1.138.Final-redhat-00001", "4.1.137.Final-redhat-00005")).isPositive();
    }

    @Test
    void ordersUndertowReleases() {
        assertThat(Versions.compare("2.4.4.Final", "2.4.5.Final")).isNegative();
        assertThat(Versions.compare("2.3.20.Final", "2.4.4.Final")).isNegative();
    }
}
