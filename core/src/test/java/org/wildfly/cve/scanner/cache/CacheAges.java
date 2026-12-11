/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.cache;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.time.Instant;
import java.util.stream.Stream;

/** Test helper making the entries of a disk cache look older. */
public final class CacheAges {

    private CacheAges() {
    }

    /**
     * @param directory the cache directory
     * @param age how long ago the entries are made to look stored
     * @throws IOException if an entry cannot be modified
     */
    public static void age(final Path directory, final Duration age) throws IOException {
        try (Stream<Path> files = Files.walk(directory)) {
            for (Path file : files.filter(Files::isRegularFile).toList()) {
                Files.setLastModifiedTime(file, FileTime.from(Instant.now().minus(age)));
            }
        }
    }
}
