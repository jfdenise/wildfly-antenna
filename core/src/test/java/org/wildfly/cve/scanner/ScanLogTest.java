/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

class ScanLogTest {

    @Test
    void anInvalidValueIsAWarningUnlessTheLogShowsItDifferently() {
        final List<String> warnings = new ArrayList<>();
        final ScanLog log = new ScanLog() {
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

        log.invalid("the version does not exist");

        assertThat(warnings).containsExactly("the version does not exist");
    }
}
