/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.cache;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;

class CachedFetchTest {

    private static final Duration MAX_AGE = Duration.ofHours(24);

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

    private static JsonNode text(final String value) {
        return JsonNodeFactory.instance.textNode(value);
    }

    @Test
    void recentEntryIsUsedWithoutDownloading() {
        final ResponseCache cache = new DiskResponseCache(dir);
        cache.put(CacheBucket.OSV_VULNERABILITY, "A", text("cached"));
        final AtomicInteger downloads = new AtomicInteger();

        final Optional<JsonNode> result = CachedFetch.get(cache, CacheBucket.OSV_VULNERABILITY, "A", MAX_AGE, log,
                () -> {
                    downloads.incrementAndGet();
                    return Optional.of(text("downloaded"));
                });

        assertThat(result).contains(text("cached"));
        assertThat(downloads).hasValue(0);
    }

    @Test
    void missingEntryIsDownloadedAndStored() {
        final ResponseCache cache = new DiskResponseCache(dir);

        final Optional<JsonNode> result = CachedFetch.get(cache, CacheBucket.OSV_VULNERABILITY, "A", MAX_AGE, log,
                () -> Optional.of(text("downloaded")));

        assertThat(result).contains(text("downloaded"));
        assertThat(cache.get(CacheBucket.OSV_VULNERABILITY, "A")).contains(text("downloaded"));
    }

    @Test
    void expiredEntryIsDownloadedAgain() throws IOException {
        final ResponseCache cache = new DiskResponseCache(dir);
        cache.put(CacheBucket.OSV_VULNERABILITY, "A", text("old"));
        CacheAges.age(dir, Duration.ofHours(25));

        final Optional<JsonNode> result = CachedFetch.get(cache, CacheBucket.OSV_VULNERABILITY, "A", MAX_AGE, log,
                () -> Optional.of(text("new")));

        assertThat(result).contains(text("new"));
        assertThat(cache.isFresh(CacheBucket.OSV_VULNERABILITY, "A", MAX_AGE)).isTrue();
        assertThat(warnings).isEmpty();
    }

    @Test
    void failedRefreshUsesTheLastCopyWithAWarning() throws IOException {
        final ResponseCache cache = new DiskResponseCache(dir);
        cache.put(CacheBucket.OSV_VULNERABILITY, "A", text("old"));
        CacheAges.age(dir, Duration.ofHours(25));

        final Optional<JsonNode> result = CachedFetch.get(cache, CacheBucket.OSV_VULNERABILITY, "A", MAX_AGE, log,
                () -> {
                    throw new LookupException("HTTP 500");
                });

        assertThat(result).contains(text("old"));
        assertThat(warnings).singleElement().satisfies(w -> assertThat(w).contains("HTTP 500").contains("last copy"));
    }

    @Test
    void failedDownloadWithoutCopyFails() {
        final ResponseCache cache = new DiskResponseCache(dir);

        assertThatThrownBy(() -> CachedFetch.get(cache, CacheBucket.OSV_VULNERABILITY, "A", MAX_AGE, log, () -> {
            throw new LookupException("HTTP 500");
        })).isInstanceOf(LookupException.class).hasMessageContaining("HTTP 500");
    }

    @Test
    void freshnessFollowsTheAgeOfTheEntry() throws IOException {
        final ResponseCache cache = new DiskResponseCache(dir);
        assertThat(cache.isFresh(CacheBucket.OSV_QUERY, "A", MAX_AGE)).isFalse();

        cache.put(CacheBucket.OSV_QUERY, "A", text("v"));
        assertThat(cache.isFresh(CacheBucket.OSV_QUERY, "A", MAX_AGE)).isTrue();

        CacheAges.age(dir, Duration.ofHours(25));
        assertThat(cache.isFresh(CacheBucket.OSV_QUERY, "A", MAX_AGE)).isFalse();
        assertThat(cache.isFresh(CacheBucket.OSV_QUERY, "A", Duration.ofHours(48))).isTrue();
        assertThat(cache.contains(CacheBucket.OSV_QUERY, "A")).isTrue();
    }
}
