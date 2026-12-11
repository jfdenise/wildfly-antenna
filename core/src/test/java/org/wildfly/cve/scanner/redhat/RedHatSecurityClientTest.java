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
import java.util.Set;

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
                if (uri.toString().contains("securitydata/cve.json?package=")) {
                    return Optional.of(MAPPER.readTree("""
                            [{"CVE": "CVE-2024-1111"}, {"CVE": "CVE-2024-2222"}]
                            """));
                }
                return Optional.of(MAPPER.readTree("""
                        {
                          "vulnerabilities": [{
                            "cve": "CVE-2024-1234",
                            "notes": [{"category": "description", "text": "test"}]
                          }]
                        }
                        """));
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }

        @Override
        public Optional<String> getText(final URI uri) {
            throw new UnsupportedOperationException();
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
    void packageSearchAnswerIsNotAskedAgain() {
        final Http http = new Http();
        final ResponseCache cache = new DiskResponseCache(dir);

        final Set<String> first = client(http, cache).findCves("pkg-a");
        final Set<String> second = client(http, cache).findCves("pkg-a");

        assertThat(first).containsExactly("CVE-2024-1111", "CVE-2024-2222");
        assertThat(second).containsExactly("CVE-2024-1111", "CVE-2024-2222");
        assertThat(http.gets).isEqualTo(1);
    }

    @Test
    void expiredPackageSearchIsAskedAgain() throws IOException {
        final Http http = new Http();
        final ResponseCache cache = new DiskResponseCache(dir);
        client(http, cache).findCves("pkg-a");
        CacheAges.age(dir, Duration.ofHours(25));

        client(http, cache).findCves("pkg-a");

        assertThat(http.gets).isEqualTo(2);
    }

    @Test
    void vexDocumentIsNotAskedAgain() {
        final Http http = new Http();
        final ResponseCache cache = new DiskResponseCache(dir);

        final Optional<VexDocument> first = client(http, cache).fetchVex("CVE-2024-1234");
        final Optional<VexDocument> second = client(http, cache).fetchVex("CVE-2024-1234");

        assertThat(first).isPresent();
        assertThat(second).isPresent();
        assertThat(first.get().cve()).isEqualTo("CVE-2024-1234");
        assertThat(http.gets).isEqualTo(1);
    }

    @Test
    void expiredVexDocumentIsAskedAgain() throws IOException {
        final Http http = new Http();
        final ResponseCache cache = new DiskResponseCache(dir);
        client(http, cache).fetchVex("CVE-2024-1234");
        CacheAges.age(dir, Duration.ofDays(8));

        client(http, cache).fetchVex("CVE-2024-1234");

        assertThat(http.gets).isEqualTo(2);
    }

    @Test
    void failedRefreshUsesTheLastAnswerWithAWarning() throws IOException {
        final Http http = new Http();
        final ResponseCache cache = new DiskResponseCache(dir);
        client(http, cache).fetchVex("CVE-2024-1234");
        CacheAges.age(dir, Duration.ofDays(8));

        http.failing = true;
        final Optional<VexDocument> doc = client(http, cache).fetchVex("CVE-2024-1234");
        assertThat(doc).isPresent();
        assertThat(doc.get().cve()).isEqualTo("CVE-2024-1234");
        assertThat(warnings).anyMatch(w -> w.contains("last copy"));
    }
}
