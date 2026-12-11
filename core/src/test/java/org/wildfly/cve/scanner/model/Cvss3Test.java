/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class Cvss3Test {

    @Test
    void computesKnownBaseScores() {
        assertThat(Cvss3.baseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).contains(9.8);
        assertThat(Cvss3.baseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N")).contains(7.5);
        assertThat(Cvss3.baseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")).contains(10.0);
        assertThat(Cvss3.baseScore("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N")).contains(5.9);
        assertThat(Cvss3.baseScore("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")).contains(6.1);
    }

    @Test
    void scoresZeroWhenThereIsNoImpact() {
        assertThat(Cvss3.baseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")).contains(0.0);
    }

    @Test
    void ignoresVectorsItCannotScore() {
        assertThat(Cvss3.baseScore(null)).isEmpty();
        assertThat(Cvss3.baseScore("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N")).isEmpty();
        assertThat(Cvss3.baseScore("CVSS:3.1/AV:N/AC:L")).isEmpty();
    }

    @Test
    void mapsScoresToTheCvssSeverities() {
        assertThat(Cvss3.severity(0.0)).isEqualTo(Severity.NONE);
        assertThat(Cvss3.severity(3.9)).isEqualTo(Severity.LOW);
        assertThat(Cvss3.severity(5.9)).isEqualTo(Severity.MEDIUM);
        assertThat(Cvss3.severity(7.5)).isEqualTo(Severity.HIGH);
        assertThat(Cvss3.severity(9.8)).isEqualTo(Severity.CRITICAL);
    }
}
