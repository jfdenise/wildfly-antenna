/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.cache;

import java.nio.file.Path;
import java.time.Duration;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;

/**
 * Cache of the JSON responses of the vulnerability data sources.
 */
public interface ResponseCache {

    /**
     * @return a cache that never stores anything
     */
    static ResponseCache disabled() {
        return new ResponseCache() {
            @Override
            public Optional<JsonNode> get(final CacheBucket bucket, final String key) {
                return Optional.empty();
            }

            @Override
            public void put(final CacheBucket bucket, final String key, final JsonNode value) {
            }
        };
    }

    /**
     * @param bucket the kind of response
     * @return the directory where the responses of a kind are stored, empty if they are not stored on disk
     */
    default Optional<Path> location(final CacheBucket bucket) {
        return Optional.empty();
    }

    /**
     * @param bucket the kind of response
     * @param key the key within the bucket
     * @return {@code true} if a response is cached, without reading it
     */
    default boolean contains(final CacheBucket bucket, final String key) {
        return false;
    }

    /**
     * @param bucket the kind of response
     * @param key the key within the bucket
     * @param maxAge how long ago the response may have been stored
     * @return {@code true} if a response is cached and not older than {@code maxAge}, without reading it
     */
    default boolean isFresh(final CacheBucket bucket, final String key, final Duration maxAge) {
        return getFresh(bucket, key, maxAge).isPresent();
    }

    /**
     * @param bucket the kind of response
     * @param key the key within the bucket
     * @return the cached response, empty if there is none
     */
    Optional<JsonNode> get(CacheBucket bucket, String key);

    /**
     * @param bucket the kind of response
     * @param key the key within the bucket
     * @param maxAge how long ago the response may have been stored
     * @return the cached response, empty if there is none or it is older than {@code maxAge}. A cache that does not
     *         record when responses were stored returns them whatever their age.
     */
    default Optional<JsonNode> getFresh(final CacheBucket bucket, final String key, final Duration maxAge) {
        return get(bucket, key);
    }

    /**
     * Stores a response. A failure to store is not an error, the response is just not cached.
     *
     * @param bucket the kind of response
     * @param key the key within the bucket
     * @param value the response
     */
    void put(CacheBucket bucket, String key, JsonNode value);
}
