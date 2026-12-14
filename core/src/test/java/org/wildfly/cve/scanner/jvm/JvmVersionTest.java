/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.jvm;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class JvmVersionTest {

    private static JvmVersion v(final String value) {
        return JvmVersion.parse(value).orElseThrow(() -> new AssertionError("not a version: " + value));
    }

    @Test
    void parsesTheFormsOfJavaVersions() {
        assertThat(v("21.0.7").feature()).isEqualTo(21);
        assertThat(v("25").feature()).isEqualTo(25);
        assertThat(v("8u452").feature()).isEqualTo(8);
        assertThat(v("1.8.0_452").feature()).isEqualTo(8);
        assertThat(v("11.0.32.1").toString()).isEqualTo("11.0.32.1");
        // a build or a qualifier is not part of the version
        assertThat(v("21.0.7+6-LTS")).isEqualTo(v("21.0.7"));
        assertThat(v("21.0.7-LTS")).isEqualTo(v("21.0.7"));
    }

    @Test
    void legacyJava8FormsAreTheSameVersion() {
        assertThat(v("8u452")).isEqualTo(v("1.8.0_452")).hasSameHashCodeAs(v("1.8.0_452"));
        assertThat(v("8u452")).isLessThan(v("8u462"));
        assertThat(v("1.8.0_452")).isLessThan(v("8u462"));
    }

    @Test
    void comparesSegmentsNumerically() {
        assertThat(v("21.0.13.0.3")).isGreaterThan(v("21.0.13"));
        assertThat(v("21.0.13")).isGreaterThan(v("21.0.12.1"));
        assertThat(v("21.0.10")).isGreaterThan(v("21.0.9"));
        assertThat(v("25")).isEqualTo(v("25.0.0")).hasSameHashCodeAs(v("25.0.0"));
        assertThat(v("25.0.1")).isGreaterThan(v("25"));
    }

    @Test
    void countsTheSegments() {
        assertThat(v("21.0.13.1.2").size()).isEqualTo(5);
        assertThat(v("21.0.13").size()).isEqualTo(3);
    }

    @Test
    void rejectsWhatIsNotAVersion() {
        for (String value : new String[] { "", "lts", "21.x", "21..7", "u452", "-21", "21.0.7.", null }) {
            assertThat(JvmVersion.parse(value)).as(String.valueOf(value)).isEmpty();
        }
    }
}
