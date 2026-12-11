/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.cache;

import java.time.Duration;
import java.util.Optional;
import java.util.function.Supplier;

import com.fasterxml.jackson.databind.JsonNode;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;

/**
 * Reads a response from the cache when it is recent enough, downloads it otherwise, and falls back on the last cached
 * copy when the download fails.
 */
public final class CachedFetch {

    private CachedFetch() {
    }

    /**
     * @param cache the cache
     * @param bucket the kind of response
     * @param key the key within the bucket
     * @param maxAge how long ago the cached response may have been stored
     * @param log receives the warning when the last copy is used
     * @param download downloads the response, empty if the source has none
     * @return the cached response if it is recent, else the downloaded one, stored in the cache. If the download fails
     *         and an older copy is cached, that copy, after a warning.
     * @throws LookupException if the download fails and nothing is cached
     */
    public static Optional<JsonNode> get(final ResponseCache cache, final CacheBucket bucket, final String key,
            final Duration maxAge, final ScanLog log, final Supplier<Optional<JsonNode>> download) {
        final Optional<JsonNode> fresh = cache.getFresh(bucket, key, maxAge);
        if (fresh.isPresent()) {
            return fresh;
        }
        try {
            final Optional<JsonNode> downloaded = download.get();
            downloaded.ifPresent(node -> cache.put(bucket, key, node));
            return downloaded;
        } catch (LookupException e) {
            final Optional<JsonNode> stale = cache.get(bucket, key);
            if (stale.isEmpty()) {
                throw e;
            }
            log.warn("Failed to refresh " + bucket.directory() + " " + key + " (" + e.getMessage()
                    + "), using the last copy");
            return stale;
        }
    }
}
