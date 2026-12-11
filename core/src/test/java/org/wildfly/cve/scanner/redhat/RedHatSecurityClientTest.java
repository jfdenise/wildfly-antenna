/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.redhat;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.cache.CacheAges;
import org.wildfly.cve.scanner.cache.DiskResponseCache;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.http.JsonHttpClient;

class RedHatSecurityClientTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @TempDir
    Path dir;

    private final List<String> warnings = new ArrayList<>();
    private final ScanLog log = new ScanLog() {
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

    private static final class Http implements JsonHttpClient {
        int gets;
        boolean failing;

        @Override
        public Optional<JsonNode> get(final URI uri) {
            gets++;
            if (failing) {
                throw new LookupException("HTTP 500");
            }
            try {
                return Optional.of(MAPPER.readTree("[{\"CVE\": \"CVE-2024-1\"}, {\"CVE\": \"CVE-2024-2\"}]"));
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }

        @Override
        public JsonNode post(final URI uri, final JsonNode body) {
            throw new UnsupportedOperationException();
        }
    }

    private RedHatSecurityClient client(final Http http, final ResponseCache cache) {
        return new RedHatSecurityClient(http, cache, log, Duration.ofHours(24), Duration.ofDays(7));
    }

    @Test
    void recentPackageAnswerIsNotAskedAgain() {
        final Http http = new Http();
        final ResponseCache cache = new DiskResponseCache(dir);

        assertThat(client(http, cache).findCves("pkg")).containsExactly("CVE-2024-1", "CVE-2024-2");
        assertThat(client(http, cache).findCves("pkg")).containsExactly("CVE-2024-1", "CVE-2024-2");

        assertThat(http.gets).isEqualTo(1);
    }

    @Test
    void expiredPackageAnswerIsAskedAgain() throws IOException {
        final Http http = new Http();
        final ResponseCache cache = new DiskResponseCache(dir);
        client(http, cache).findCves("pkg");
        CacheAges.age(dir, Duration.ofHours(25));

        client(http, cache).findCves("pkg");

        assertThat(http.gets).isEqualTo(2);
    }

    @Test
    void failedRefreshUsesTheLastAnswerWithAWarning() throws IOException {
        final Http http = new Http();
        final ResponseCache cache = new DiskResponseCache(dir);
        client(http, cache).findCves("pkg");
        CacheAges.age(dir, Duration.ofHours(25));

        http.failing = true;
        assertThat(client(http, cache).findCves("pkg")).containsExactly("CVE-2024-1", "CVE-2024-2");
        assertThat(warnings).anyMatch(w -> w.contains("last copy"));
    }
}
