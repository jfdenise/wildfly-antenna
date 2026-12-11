/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.osv;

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
import org.wildfly.cve.scanner.cache.CacheBucket;
import org.wildfly.cve.scanner.cache.DiskResponseCache;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.http.JsonHttpClient;

class OsvClientTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Duration QUERY_MAX_AGE = Duration.ofHours(24);
    private static final Duration DOCUMENT_MAX_AGE = Duration.ofDays(7);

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

    /** Answers the queries with one advisory, and the advisory requests with a minimal document. */
    private static final class Http implements JsonHttpClient {
        int posts;
        int gets;
        boolean failing;

        @Override
        public Optional<JsonNode> get(final URI uri) {
            gets++;
            if (failing) {
                throw new LookupException("HTTP 500");
            }
            return Optional.of(json("{\"id\": \"GHSA-1\", \"summary\": \"s\"}"));
        }

        @Override
        public JsonNode post(final URI uri, final JsonNode body) {
            posts++;
            if (failing) {
                throw new LookupException("HTTP 500");
            }
            return json("{\"results\": [{\"vulns\": [{\"id\": \"GHSA-1\"}]}]}");
        }
    }

    private static JsonNode json(final String text) {
        try {
            return MAPPER.readTree(text);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private OsvClient client(final Http http, final ResponseCache cache) {
        return new OsvClient(http, cache, log, QUERY_MAX_AGE, DOCUMENT_MAX_AGE);
    }

    @Test
    void recentAnswerIsNotAskedAgain() {
        final Http http = new Http();
        final ResponseCache cache = new DiskResponseCache(dir);
        final OsvQuery query = OsvQuery.maven("g:a", "1.0");

        assertThat(client(http, cache).findVulnerabilityIds(List.of(query))).containsEntry(query, List.of("GHSA-1"));
        assertThat(client(http, cache).findVulnerabilityIds(List.of(query))).containsEntry(query, List.of("GHSA-1"));

        assertThat(http.posts).isEqualTo(1);
    }

    @Test
    void expiredAnswerIsAskedAgain() throws IOException {
        final Http http = new Http();
        final ResponseCache cache = new DiskResponseCache(dir);
        final OsvQuery query = OsvQuery.maven("g:a", "1.0");
        client(http, cache).findVulnerabilityIds(List.of(query));
        CacheAges.age(dir, Duration.ofHours(25));

        client(http, cache).findVulnerabilityIds(List.of(query));

        assertThat(http.posts).isEqualTo(2);
    }

    @Test
    void emptyAnswerDoesNotStayForever() throws IOException {
        final ResponseCache cache = new DiskResponseCache(dir);
        final OsvQuery query = OsvQuery.maven("g:a", "1.0");
        cache.put(CacheBucket.OSV_QUERY, query.cacheKey(), MAPPER.createArrayNode());
        CacheAges.age(dir, Duration.ofHours(25));
        final Http http = new Http();

        assertThat(client(http, cache).findVulnerabilityIds(List.of(query))).containsEntry(query, List.of("GHSA-1"));
    }

    @Test
    void failedBatchUsesTheStaleIdsWithAWarning() throws IOException {
        final Http http = new Http();
        final ResponseCache cache = new DiskResponseCache(dir);
        final OsvQuery query = OsvQuery.maven("g:a", "1.0");
        client(http, cache).findVulnerabilityIds(List.of(query));
        CacheAges.age(dir, Duration.ofHours(25));

        http.failing = true;
        assertThat(client(http, cache).findVulnerabilityIds(List.of(query))).containsEntry(query, List.of("GHSA-1"));
        assertThat(warnings).anyMatch(w -> w.contains("OSV batch query failed"));
    }

    @Test
    void failedBatchWithoutCopyFindsNothing() {
        final Http http = new Http();
        http.failing = true;
        final OsvQuery query = OsvQuery.maven("g:a", "1.0");

        assertThat(client(http, new DiskResponseCache(dir)).findVulnerabilityIds(List.of(query)))
                .containsEntry(query, List.of());
    }

    @Test
    void advisoryIsKeptLongerThanTheQueryAnswer() throws IOException {
        final Http http = new Http();
        final ResponseCache cache = new DiskResponseCache(dir);
        client(http, cache).fetchVulnerability("GHSA-1");

        CacheAges.age(dir, Duration.ofDays(2));
        client(http, cache).fetchVulnerability("GHSA-1");
        assertThat(http.gets).isEqualTo(1);

        CacheAges.age(dir, Duration.ofDays(8));
        client(http, cache).fetchVulnerability("GHSA-1");
        assertThat(http.gets).isEqualTo(2);
    }

    @Test
    void expiredAdvisoryFallsBackOnTheLastCopyWhenTheDownloadFails() throws IOException {
        final Http http = new Http();
        final ResponseCache cache = new DiskResponseCache(dir);
        client(http, cache).fetchVulnerability("GHSA-1");
        CacheAges.age(dir, Duration.ofDays(8));

        http.failing = true;
        assertThat(client(http, cache).fetchVulnerability("GHSA-1")).isPresent();
        assertThat(warnings).anyMatch(w -> w.contains("last copy"));
    }
}
