/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.jvm;

import java.net.URI;
import java.time.Duration;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.cache.CacheBucket;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.http.JsonHttpClient;
import org.wildfly.cve.scanner.util.Json;

/**
 * Client of the Temurin Vulnerability Disclosure Report, published as GitHub releases by
 * {@code https://github.com/adoptium/temurin-vdr-generator}.
 * <p>
 * The latest release is found from the redirection of {@code releases/latest}, so that the GitHub API, which is
 * limited to 60 requests per hour and address, is not used. One release holds the vulnerabilities of every JDK, the
 * release does not depend on the JVM scanned. A release never changes, so the report is reduced to the fields used and
 * cached with its tag; after {@code maxAge} the latest tag is asked again, and the report is only downloaded again when
 * it is another one. When GitHub cannot be reached the cached report is used, however old, after a warning.
 */
public final class TemurinVdrClient {

    private static final String REPOSITORY = "https://github.com/adoptium/temurin-vdr-generator/releases/";
    private static final URI LATEST = URI.create(REPOSITORY + "latest");
    private static final String KEY = "release";
    private static final String OPENJDK_RATING = "OpenJDK Vulnerability";
    private static final Pattern TAG = Pattern.compile("/releases/tag/([A-Za-z0-9._-]+)$");

    private final JsonHttpClient http;
    private final ResponseCache cache;
    private final ScanLog log;
    private final Duration maxAge;

    /**
     * @param http the client used to reach GitHub
     * @param cache the cache of the report
     * @param log receives the warnings
     * @param maxAge how long the cached report is used before the latest release is asked again
     */
    public TemurinVdrClient(final JsonHttpClient http, final ResponseCache cache, final ScanLog log,
            final Duration maxAge) {
        this.http = http;
        this.cache = cache;
        this.log = log;
        this.maxAge = maxAge;
    }

    /**
     * @return the report of the latest release
     * @throws LookupException if GitHub cannot be reached and no report is cached, or the release is not a report
     */
    public TemurinVdr latest() {
        final Optional<JsonNode> fresh = cache.getFresh(CacheBucket.OPENJDK_VDR, KEY, maxAge);
        if (fresh.isPresent()) {
            return TemurinVdr.fromReduced(fresh.get());
        }
        final Optional<JsonNode> cached = cache.get(CacheBucket.OPENJDK_VDR, KEY);
        try {
            final String tag = latestTag();
            if (cached.isPresent() && tag.equals(Json.text(cached.get(), "tag"))) {
                // Same release: keep it, and record that it was checked
                cache.put(CacheBucket.OPENJDK_VDR, KEY, cached.get());
                return TemurinVdr.fromReduced(cached.get());
            }
            final JsonNode reduced = download(tag);
            cache.put(CacheBucket.OPENJDK_VDR, KEY, reduced);
            return TemurinVdr.fromReduced(reduced);
        } catch (LookupException e) {
            if (cached.isEmpty()) {
                throw e;
            }
            log.warn("Failed to get the latest Temurin VDR (" + e.getMessage() + "), using the last copy, "
                    + Json.text(cached.get(), "tag"));
            return TemurinVdr.fromReduced(cached.get());
        }
    }

    private String latestTag() {
        final Optional<String> location = http.redirectLocation(LATEST);
        final Matcher matcher = location.map(TAG::matcher).orElse(null);
        if (matcher == null || !matcher.find()) {
            throw new LookupException("No release found at " + LATEST);
        }
        return matcher.group(1);
    }

    private JsonNode download(final String tag) {
        final URI uri = URI.create(REPOSITORY + "download/" + tag + "/" + tag + ".json");
        final JsonNode document = http.get(uri)
                .orElseThrow(() -> new LookupException("The release " + tag + " has no report at " + uri));
        return reduce(tag, document);
    }

    /**
     * Keeps the fields used. A vulnerability listed several times, as a CVE of the report is, is kept once, with the
     * entry that has a version range: another one has none.
     */
    static ObjectNode reduce(final String tag, final JsonNode document) {
        final ObjectNode reduced = JsonNodeFactory.instance.objectNode();
        reduced.put("tag", tag);
        final ArrayNode vulnerabilities = reduced.putArray("vulnerabilities");
        for (JsonNode vulnerability : document.path("vulnerabilities")) {
            final String range = range(vulnerability);
            if (range.isEmpty()) {
                continue;
            }
            final ObjectNode node = vulnerabilities.addObject();
            node.put("id", Json.text(vulnerability, "id"));
            node.put("description", Json.text(vulnerability, "description"));
            final String published = Json.text(vulnerability, "published");
            node.put("published", published.length() >= "YYYY-MM-DD".length() ? published.substring(0, 10) : published);
            node.put("range", range);
            final ArrayNode ratings = node.putArray("ratings");
            for (JsonNode rating : vulnerability.path("ratings")) {
                final String source = Json.text(rating.path("source"), "name");
                // The OpenJDK rating comes first, it is the one of the advisory
                final ObjectNode out = source.equals(OPENJDK_RATING) ? ratings.insertObject(0) : ratings.addObject();
                out.put("source", source);
                out.put("url", Json.text(rating.path("source"), "url"));
                if (rating.hasNonNull("score")) {
                    out.put("score", rating.get("score").asDouble());
                }
                out.put("vector", Json.text(rating, "vector"));
            }
        }
        return reduced;
    }

    private static String range(final JsonNode vulnerability) {
        for (JsonNode affect : vulnerability.path("affects")) {
            for (JsonNode version : affect.path("versions")) {
                final String range = Json.text(version, "range");
                if (!range.isEmpty()) {
                    return range;
                }
            }
        }
        return "";
    }
}
