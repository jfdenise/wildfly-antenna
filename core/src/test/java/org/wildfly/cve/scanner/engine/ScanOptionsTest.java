/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;

import org.junit.jupiter.api.Test;

class ScanOptionsTest {

    @Test
    void answersExpireAfterADayByDefaultAndDocumentsAfterAWeek() {
        final ScanOptions options = ScanOptions.builder().build();

        assertThat(options.cacheMaxAge()).isEqualTo(Duration.ofHours(24));
        assertThat(options.documentMaxAge()).isEqualTo(Duration.ofDays(7));
    }

    @Test
    void documentsAreKeptSevenTimesLongerThanTheAnswers() {
        final ScanOptions options = ScanOptions.builder().cacheMaxAge(Duration.ofHours(2)).build();

        assertThat(options.cacheMaxAge()).isEqualTo(Duration.ofHours(2));
        assertThat(options.documentMaxAge()).isEqualTo(Duration.ofHours(14));
    }

    @Test
    void maxAgeMustBePositive() {
        assertThatThrownBy(() -> ScanOptions.builder().cacheMaxAge(Duration.ZERO))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ScanOptions.builder().cacheMaxAge(Duration.ofHours(-1)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void maxAgeMustNotBeNull() {
        assertThatThrownBy(() -> ScanOptions.builder().cacheMaxAge(null))
                .isInstanceOf(NullPointerException.class).hasMessage("cacheMaxAge");
    }
}
