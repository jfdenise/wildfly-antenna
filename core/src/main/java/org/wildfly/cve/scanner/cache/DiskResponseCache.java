/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.cache;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * {@link ResponseCache} storing one JSON file per response under {@code <directory>/<bucket>/<key>.json}.
 * <p>
 * Files are written to a temporary file and moved, so that concurrent scans never read a partial response.
 */
public final class DiskResponseCache implements ResponseCache {

    private final ObjectMapper mapper = new ObjectMapper();
    private final Path directory;

    /**
     * @param directory the root directory, created on demand
     */
    public DiskResponseCache(final Path directory) {
        this.directory = Objects.requireNonNull(directory, "directory");
    }

    @Override
    public Optional<Path> location(final CacheBucket bucket) {
        return Optional.of(directory.resolve(bucket.directory()));
    }

    @Override
    public boolean contains(final CacheBucket bucket, final String key) {
        return Files.isRegularFile(file(bucket, key));
    }

    @Override
    public boolean isFresh(final CacheBucket bucket, final String key, final Duration maxAge) {
        try {
            final Path file = file(bucket, key);
            return Files.isRegularFile(file)
                    && !Files.getLastModifiedTime(file).toInstant().isBefore(Instant.now().minus(maxAge));
        } catch (IOException e) {
            return false;
        }
    }

    @Override
    public Optional<JsonNode> get(final CacheBucket bucket, final String key) {
        final Path file = file(bucket, key);
        if (!Files.isRegularFile(file)) {
            return Optional.empty();
        }
        try {
            return Optional.of(mapper.readTree(file.toFile()));
        } catch (IOException e) {
            // An unreadable entry is treated as absent and gets replaced
            return Optional.empty();
        }
    }

    @Override
    public Optional<JsonNode> getFresh(final CacheBucket bucket, final String key, final Duration maxAge) {
        try {
            final Path file = file(bucket, key);
            if (!Files.isRegularFile(file)
                    || Files.getLastModifiedTime(file).toInstant().isBefore(Instant.now().minus(maxAge))) {
                return Optional.empty();
            }
        } catch (IOException e) {
            return Optional.empty();
        }
        return get(bucket, key);
    }

    @Override
    public void put(final CacheBucket bucket, final String key, final JsonNode value) {
        final Path file = file(bucket, key);
        try {
            Files.createDirectories(file.getParent());
            final Path tmp = Files.createTempFile(file.getParent(), "entry", ".tmp");
            mapper.writeValue(tmp.toFile(), value);
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            // Not caching is not an error
        }
    }

    private Path file(final CacheBucket bucket, final String key) {
        return directory.resolve(bucket.directory()).resolve(fileName(key) + ".json");
    }

    private static String fileName(final String key) {
        return key.replaceAll("[^A-Za-z0-9_.-]", "_");
    }
}
