/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.jvm;

import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;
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
 * Client of the list of the Eclipse Temurin releases published by the Adoptium API, used to tell whether the version of
 * a JVM exists: the Temurin VDR only gives the last affected version of a vulnerability, so an invented version would
 * be reported with no vulnerability, or with all of them.
 * <p>
 * A release is its version and its build ({@code 21.0.13.1+2-LTS} is {@code 21.0.13.1}, build {@code 2}).
 * <p>
 * The list of a feature release is a few hundred bytes, it is cached per release. It is empty for a release that is not
 * a Temurin one ({@code 2}, {@code 9}). The versions are only checked from {@link #FIRST_CHECKED}. When Adoptium cannot be reached the cached list is used, however old, after a
 * warning.
 */
public final class AdoptiumReleases {

    /** The first feature release whose versions are checked, for the older ones only the release is. */
    public static final int FIRST_CHECKED = 17;

    private static final Pattern BUILD = Pattern.compile("\\+(\\d+)");

    /**
     * A Temurin release.
     *
     * @param version its numbers, {@code 21.0.13.1}
     * @param build its build, {@code 2}, {@code null} if the notation has none
     */
    public record Release(JvmVersion version, Integer build) {

        /**
         * @param value a version of {@code java -version}, {@code 21.0.13.1+2-LTS}
         * @return the release, empty if the value is not a version
         */
        static Optional<Release> parse(final String value) {
            final Matcher matcher = BUILD.matcher(value);
            return JvmVersion.parse(value)
                    .map(version -> new Release(version, matcher.find() ? Integer.valueOf(matcher.group(1)) : null));
        }
    }

    /**
     * Tells whether a version, and its build if it has one, is one of the releases. A version with no build matches
     * any build of it: {@code java -version} users often give the numbers only.
     *
     * @param releases the releases of the feature release
     * @param version the numbers of the version
     * @param build its build, {@code null} if none was given
     * @return {@code true} if there is such a release
     */
    public static boolean contains(final Set<Release> releases, final JvmVersion version, final Integer build) {
        return releases.stream().anyMatch(r -> r.version().equals(version) && (build == null || build.equals(r.build())));
    }

    private static final String URL = "https://api.adoptium.net/v3/info/release_versions"
            + "?release_type=ga&page_size=100&sort_order=DESC&version=%5B";

    private final JsonHttpClient http;
    private final ResponseCache cache;
    private final ScanLog log;
    private final Duration maxAge;

    /**
     * @param http the client used to reach Adoptium
     * @param cache the cache of the lists
     * @param log receives the warnings
     * @param maxAge how long a cached list is used before it is asked again
     */
    public AdoptiumReleases(final JsonHttpClient http, final ResponseCache cache, final ScanLog log,
            final Duration maxAge) {
        this.http = http;
        this.cache = cache;
        this.log = log;
        this.maxAge = maxAge;
    }

    /**
     * @param feature the feature release, {@code 21}
     * @return its Temurin releases, empty if Adoptium knows none
     * @throws LookupException if Adoptium cannot be reached and no list is cached
     */
    public Set<Release> releases(final int feature) {
        final String key = Integer.toString(feature);
        final Optional<JsonNode> fresh = cache.getFresh(CacheBucket.OPENJDK_RELEASES, key, maxAge);
        if (fresh.isPresent()) {
            return read(fresh.get());
        }
        try {
            final JsonNode reduced = download(feature);
            cache.put(CacheBucket.OPENJDK_RELEASES, key, reduced);
            return read(reduced);
        } catch (LookupException e) {
            final Optional<JsonNode> cached = cache.get(CacheBucket.OPENJDK_RELEASES, key);
            if (cached.isEmpty()) {
                throw e;
            }
            log.warn("Failed to get the Temurin " + feature + " releases (" + e.getMessage() + "), using the last copy");
            return read(cached.get());
        }
    }

    private JsonNode download(final int feature) {
        final URI uri = URI.create(URL + feature + "," + (feature + 1) + ")");
        final JsonNode document = http.get(uri).orElse(null);
        final ObjectNode reduced = JsonNodeFactory.instance.objectNode();
        final ArrayNode versions = reduced.putArray("versions");
        if (document != null) {
            for (JsonNode version : document.path("versions")) {
                final String openjdk = Json.text(version, "openjdk_version");
                if (!openjdk.isEmpty()) {
                    versions.add(openjdk);
                }
            }
        }
        return reduced;
    }

    private static Set<Release> read(final JsonNode reduced) {
        final Set<Release> releases = new LinkedHashSet<>();
        for (String version : Json.strings(reduced, "versions")) {
            Release.parse(version).ifPresent(releases::add);
        }
        return releases;
    }
}
