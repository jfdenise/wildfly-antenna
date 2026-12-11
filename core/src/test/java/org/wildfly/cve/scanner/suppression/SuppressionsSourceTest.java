/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.suppression;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.cache.CacheBucket;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.http.JsonHttpClient;

class SuppressionsSourceTest {

    private static final String URL = "https://example.org/suppressions.yaml";
    private static final LocalDate TODAY = LocalDate.of(2026, 12, 10);
    private static final String YAML = """
            suppressions:
            - id: rule
              match:
                package-url: ^pkg:maven/a/b@.*$
              suppress:
                cves:
                - CVE-2024-0001
            """;

    private final Map<String, JsonNode> cached = new HashMap<>();
    private final List<String> warnings = new ArrayList<>();
    private String body = YAML;
    private boolean failing;

    private final JsonHttpClient http = new JsonHttpClient() {
        @Override
        public Optional<JsonNode> get(final URI uri) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Optional<String> getText(final URI uri) {
            if (failing) {
                throw new LookupException("HTTP 500 from " + uri);
            }
            return Optional.ofNullable(body);
        }

        @Override
        public JsonNode post(final URI uri, final JsonNode request) {
            throw new UnsupportedOperationException();
        }
    };

    private final ResponseCache cache = new ResponseCache() {
        @Override
        public Optional<JsonNode> get(final CacheBucket bucket, final String key) {
            return Optional.ofNullable(cached.get(bucket + key));
        }

        @Override
        public void put(final CacheBucket bucket, final String key, final JsonNode value) {
            cached.put(bucket + key, value);
        }
    };

    private final SuppressionsSource source = new SuppressionsSource(http, cache, new ScanLog() {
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
    });

    @Test
    void fetchesAndCachesAUrl() {
        assertThat(source.load(URL, TODAY).size()).isEqualTo(1);
        assertThat(cached).hasSize(1);
        assertThat(warnings).isEmpty();
    }

    @Test
    void usesTheLastFetchedCopyWhenTheUrlIsUnreachable() {
        source.load(URL, TODAY);
        failing = true;
        assertThat(source.load(URL, TODAY).size()).isEqualTo(1);
        assertThat(warnings).singleElement().asString().contains("last copy");
    }

    @Test
    void appliesNothingWhenUnreachableAndNeverFetched() {
        failing = true;
        assertThat(source.load(URL, TODAY).isEmpty()).isTrue();
        assertThat(warnings).hasSize(1);
    }

    @Test
    void appliesNothingWhenTheUrlHoldsInvalidRules() {
        body = "suppressions:\n- id: a\n  suppress:\n    cves: [CVE-1-1]\n";
        assertThat(source.load(URL, TODAY).isEmpty()).isTrue();
        assertThat(warnings).singleElement().asString().contains("Invalid suppressions");
    }

    @Test
    void rejectsPlainHttpAndMissingFiles() {
        assertThatThrownBy(() -> source.load("http://example.org/s.yaml", TODAY))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("HTTPS");
        assertThatThrownBy(() -> source.load(Path.of("does-not-exist.yaml").toString(), TODAY))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("does-not-exist.yaml");
    }
}
