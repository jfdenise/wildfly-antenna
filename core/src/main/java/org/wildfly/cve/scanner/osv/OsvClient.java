/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.osv;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.cache.CacheBucket;
import org.wildfly.cve.scanner.cache.CachedFetch;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.http.JsonHttpClient;

/**
 * Client for the OSV.dev API.
 */
public final class OsvClient {

    private static final URI QUERY_BATCH = URI.create("https://api.osv.dev/v1/querybatch");
    private static final String VULNERABILITY_URL = "https://api.osv.dev/v1/vulns/";
    private static final int BATCH_SIZE = 500;

    private final JsonHttpClient http;
    private final ResponseCache cache;
    private final ScanLog log;
    private final Duration queryMaxAge;
    private final Duration documentMaxAge;

    /**
     * @param http the client reaching OSV.dev
     * @param cache the cache of the answers
     * @param log the log
     * @param queryMaxAge how long the list of advisories of a package is used before OSV.dev is asked again
     * @param documentMaxAge how long an advisory document is used before it is downloaded again
     */
    public OsvClient(final JsonHttpClient http, final ResponseCache cache, final ScanLog log,
            final Duration queryMaxAge, final Duration documentMaxAge) {
        this.http = http;
        this.cache = cache;
        this.log = log;
        this.queryMaxAge = queryMaxAge;
        this.documentMaxAge = documentMaxAge;
    }

    /**
     * Looks up the vulnerability ids affecting each query. Queries are sent in batches, and the answers are cached per
     * query, and asked again once they are older than the maximum age. A batch that fails is logged: its queries use
     * the last cached answer, or are reported as having no vulnerability when there is none.
     *
     * @param queries the queries
     * @return the OSV ids affecting each query, in the order of the {@code queries}
     */
    public Map<OsvQuery, List<String>> findVulnerabilityIds(final List<OsvQuery> queries) {
        final Map<OsvQuery, List<String>> results = new LinkedHashMap<>();
        final List<OsvQuery> missing = new ArrayList<>();
        for (OsvQuery query : queries) {
            final Optional<JsonNode> cached = cache.getFresh(CacheBucket.OSV_QUERY, query.cacheKey(), queryMaxAge);
            if (cached.isPresent()) {
                results.put(query, ids(cached.get()));
            } else {
                missing.add(query);
            }
        }
        log.progress("Querying OSV.dev for " + queries.size() + " packages: " + (queries.size() - missing.size())
                + " cached, " + missing.size() + " to query"
                + (missing.isEmpty() ? "" : cache.location(CacheBucket.OSV_QUERY)
                        .map(path -> ", populating the cache " + path).orElse("")));
        for (int from = 0; from < missing.size(); from += BATCH_SIZE) {
            final List<OsvQuery> batch = missing.subList(from, Math.min(from + BATCH_SIZE, missing.size()));
            query(batch, results);
            log.progress("  OSV packages: " + Math.min(from + BATCH_SIZE, missing.size()) + "/" + missing.size());
        }
        return results;
    }

    private void query(final List<OsvQuery> batch, final Map<OsvQuery, List<String>> results) {
        final ArrayNode queries = JsonNodeFactory.instance.arrayNode();
        batch.forEach(q -> queries.add(q.toJson()));
        final ObjectNode body = JsonNodeFactory.instance.objectNode();
        body.set("queries", queries);
        try {
            final JsonNode answers = http.post(QUERY_BATCH, body).path("results");
            for (int i = 0; i < batch.size(); i++) {
                final JsonNode vulns = answers.path(i).path("vulns");
                cache.put(CacheBucket.OSV_QUERY, batch.get(i).cacheKey(), vulns.isArray() ? vulns : JsonNodeFactory.instance.arrayNode());
                results.put(batch.get(i), ids(vulns));
            }
        } catch (LookupException e) {
            log.warn("OSV batch query failed: " + e.getMessage());
            for (OsvQuery q : batch) {
                // The last answer is better than none, even when it is old
                results.put(q, cache.get(CacheBucket.OSV_QUERY, q.cacheKey()).map(OsvClient::ids).orElse(List.of()));
            }
        }
    }

    private static List<String> ids(final JsonNode vulns) {
        final List<String> ids = new ArrayList<>();
        for (JsonNode vuln : vulns) {
            final String id = vuln.path("id").asText("");
            if (!id.isEmpty()) {
                ids.add(id);
            }
        }
        return ids;
    }

    /**
     * Fetches the full description of a vulnerability.
     *
     * @param id the OSV id
     * @return the vulnerability, empty if OSV does not know it
     * @throws LookupException if the request fails
     */
    public Optional<OsvVulnerability> fetchVulnerability(final String id) {
        return CachedFetch.get(cache, CacheBucket.OSV_VULNERABILITY, id, documentMaxAge, log,
                () -> http.get(URI.create(VULNERABILITY_URL + id))).flatMap(OsvVulnerability::parse);
    }
}
