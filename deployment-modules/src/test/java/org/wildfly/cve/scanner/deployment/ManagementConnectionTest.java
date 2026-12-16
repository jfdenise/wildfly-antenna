/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.deployment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class ManagementConnectionTest {

    @Test
    void acceptsLoopbackOverHttp() {
        assertThat(ManagementConnection.parse("http://localhost:9990").getHost()).isEqualTo("localhost");
        assertThat(ManagementConnection.parse("http://127.0.0.1:19990").getPort()).isEqualTo(19990);
        assertThat(ManagementConnection.parse("http://[::1]:9990").getScheme()).isEqualTo("http");
    }

    @Test
    void ignoresThePath() {
        assertThat(ManagementConnection.parse("http://localhost:9990/management").toString())
                .isEqualTo("http://localhost:9990");
    }

    @Test
    void refusesHttpForAnyOtherHost() {
        assertThatThrownBy(() -> ManagementConnection.parse("http://server.example.org:9990"))
                .isInstanceOf(ManagementException.class).hasMessageContaining("https");
        assertThatThrownBy(() -> ManagementConnection.parse("http://10.0.0.5:9990"))
                .isInstanceOf(ManagementException.class);
        // A name that merely starts like a loopback one
        assertThatThrownBy(() -> ManagementConnection.parse("http://localhost.example.org:9990"))
                .isInstanceOf(ManagementException.class);
    }

    @Test
    void acceptsHttpsForAnyHost() {
        assertThat(ManagementConnection.parse("https://server.example.org:9993").getHost())
                .isEqualTo("server.example.org");
    }

    @Test
    void refusesOtherSchemesAndCredentialsInTheUrl() {
        assertThatThrownBy(() -> ManagementConnection.parse("ftp://localhost")).isInstanceOf(ManagementException.class);
        assertThatThrownBy(() -> ManagementConnection.parse("localhost:9990")).isInstanceOf(ManagementException.class);
        assertThatThrownBy(() -> ManagementConnection.parse("https://admin:secret@server:9993"))
                .isInstanceOf(ManagementException.class).hasMessageNotContaining("secret");
    }
}
