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
 * Client of the list of the OpenJDK versions published by the Adoptium API, used to tell whether the version of a JVM
 * exists: the VDR only gives the last affected version of a vulnerability, so an invented version would be reported
 * with no vulnerability, or with all of them. The updates and the patches ({@code 21.0.13}, {@code 21.0.13.1}) are
 * defined by the OpenJDK project, every build derived from it has the same ones, so the list of Temurin is the list of
 * the versions. The build ({@code +2} of {@code 21.0.13.1+2-LTS}) does not fix anything and is not compared.
 * <p>
 * The list of a feature release is a few hundred bytes, it is cached per release. It is empty for a release that does
 * not exist ({@code 2}, {@code 9}). The versions are only checked from {@link #FIRST_CHECKED}. When Adoptium cannot be
 * reached the cached list is used, however old, after a warning.
 */
public final class AdoptiumReleases {

    /** The first feature release whose versions are checked, for the older ones only the release is. */
    public static final int FIRST_CHECKED = 17;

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
     * @return the versions of its releases, without the build, empty if Adoptium knows none
     * @throws LookupException if Adoptium cannot be reached and no list is cached
     */
    public Set<JvmVersion> releases(final int feature) {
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
            log.warn("Failed to get the OpenJDK " + feature + " releases (" + e.getMessage() + "), using the last copy");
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

    private static Set<JvmVersion> read(final JsonNode reduced) {
        final Set<JvmVersion> versions = new LinkedHashSet<>();
        for (String version : Json.strings(reduced, "versions")) {
            JvmVersion.parse(version).ifPresent(versions::add);
        }
        return versions;
    }
}
