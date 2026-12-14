/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.nvd;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.cache.CacheBucket;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.http.JsonHttpClient;

/**
 * Client of the NVD CVE API 2.0, asking for the CVEs affecting a CPE name.
 * <p>
 * The CPE name is evaluated by NVD against the version ranges of its configurations ({@code cpeName}), so only the
 * CVEs affecting that exact version are returned. NVD limits the requests to 5 per 30 seconds, 50 with an API key: the
 * requests are spaced accordingly, and the answers are cached for {@link #MAX_AGE}. A failed request falls back to
 * the last answer cached, however old it is, and is otherwise reported once and skipped.
 */
public final class NvdClient {

    /** How long a cached answer is used without asking again. */
    public static final Duration MAX_AGE = Duration.ofHours(24);

    private static final String URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?noRejected&cpeName=";
    private static final String API_KEY_HEADER = "apiKey";
    private static final long INTERVAL_MILLIS = 6_500;
    private static final long INTERVAL_WITH_KEY_MILLIS = 700;

    private final JsonHttpClient http;
    private final ResponseCache cache;
    private final ScanLog log;
    private final String apiKey;
    private final long intervalMillis;
    private long lastRequest;

    /**
     * @param http the HTTP client
     * @param cache the cache of the answers
     * @param log the log receiving the warnings
     * @param apiKey the NVD API key, {@code null} or empty to use the public rate limit
     */
    public NvdClient(final JsonHttpClient http, final ResponseCache cache, final ScanLog log, final String apiKey) {
        this.http = http;
        this.cache = cache;
        this.log = log;
        this.apiKey = apiKey == null || apiKey.isBlank() ? null : apiKey.trim();
        this.intervalMillis = this.apiKey == null ? INTERVAL_MILLIS : INTERVAL_WITH_KEY_MILLIS;
    }

    /**
     * @param cpeName a CPE 2.3 name of a component version
     * @return whether a fresh answer is cached, so that {@link #lookUp(String)} does not query NVD
     */
    public boolean isCached(final String cpeName) {
        return cache.getFresh(CacheBucket.NVD, cpeName, MAX_AGE).isPresent();
    }

    /**
     * @return the minimum delay between two NVD requests, which depends on the use of an API key
     */
    public Duration requestInterval() {
        return Duration.ofMillis(intervalMillis);
    }

    /**
     * @param cpeName a CPE 2.3 name of a component version
     * @return the CVEs NVD lists for the CPE, empty if NVD lists none or could not be reached
     */
    public synchronized List<NvdVulnerability> lookUp(final String cpeName) {
        final Optional<JsonNode> fresh = cache.getFresh(CacheBucket.NVD, cpeName, MAX_AGE);
        if (fresh.isPresent()) {
            return parse(fresh.get());
        }
        try {
            final JsonNode answer = request(cpeName);
            cache.put(CacheBucket.NVD, cpeName, answer);
            return parse(answer);
        } catch (LookupException e) {
            final Optional<JsonNode> stale = cache.get(CacheBucket.NVD, cpeName);
            if (stale.isPresent()) {
                log.warn("Failed to query NVD for " + cpeName + " (" + e.getMessage() + "), using the last answer");
                return parse(stale.get());
            }
            log.warn("Failed to query NVD for " + cpeName + ": " + e.getMessage());
            return List.of();
        }
    }

    private JsonNode request(final String cpeName) {
        final long wait = lastRequest + intervalMillis - System.currentTimeMillis();
        if (wait > 0) {
            try {
                Thread.sleep(wait);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new LookupException("Interrupted while waiting to query NVD", e);
            }
        }
        lastRequest = System.currentTimeMillis();
        final URI uri = URI.create(URL + URLEncoder.encode(cpeName, StandardCharsets.UTF_8).replace("%3A", ":")
                .replace("%2A", "*"));
        final Map<String, String> headers = apiKey == null ? Map.of() : Map.of(API_KEY_HEADER, apiKey);
        return http.get(uri, headers).orElseThrow(() -> new LookupException("NVD does not know " + cpeName));
    }

    private static List<NvdVulnerability> parse(final JsonNode answer) {
        final List<NvdVulnerability> vulnerabilities = new ArrayList<>();
        for (JsonNode vulnerability : answer.path("vulnerabilities")) {
            NvdVulnerability.parse(vulnerability).ifPresent(vulnerabilities::add);
        }
        return vulnerabilities;
    }
}
