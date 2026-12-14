/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.engine;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Function;

import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.cache.CacheBucket;
import org.wildfly.cve.scanner.cache.ResponseCache;

/**
 * Runs independent lookups concurrently.
 */
final class ParallelLookups {

    private static final int PROGRESS_STEPS = 10;

    private final int workers;
    private final ScanLog log;
    private final ResponseCache cache;

    ParallelLookups(final int workers, final ScanLog log, final ResponseCache cache) {
        this.workers = Math.max(1, workers);
        this.log = log;
        this.cache = cache;
    }

    /**
     * Applies a lookup to every key. A key whose lookup fails is reported as a warning and left out of the result. The
     * keys refused because of the request rate (HTTP 403 or 429, still refused after the retries) are reported by a
     * single warning.
     * <p>
     * The progress is reported when some answers are not cached yet and have to be downloaded, along with the location of
     * the cache being populated.
     *
     * @param keys the keys
     * @param lookup the lookup
     * @param description what is looked up, for the progress and the warnings, in the singular
     * @param bucket where the answers of the lookups are cached
     * @param maxAge how long a cached answer is used before being downloaded again
     * @param <K> the key type
     * @param <V> the value type
     * @return the values of the successful lookups, in the iteration order of the keys
     */
    <K, V> Map<K, V> run(final Collection<K> keys, final Function<K, V> lookup, final String description,
            final CacheBucket bucket, final Duration maxAge) {
        final Map<K, V> results = new LinkedHashMap<>();
        if (keys.isEmpty()) {
            return results;
        }
        final Set<K> missing = new HashSet<>();
        for (K key : keys) {
            if (!cache.isFresh(bucket, key.toString(), maxAge)) {
                missing.add(key);
            }
        }
        final String plural = plural(description);
        final int total = missing.size();
        if (total == 0) {
            log.info(keys.size() + " " + plural + " found in the cache");
        } else {
            log.progress("Downloading " + total + " " + plural + " (" + (keys.size() - total) + " cached)"
                    + cache.location(bucket).map(path -> ", populating the cache " + path).orElse(""));
        }
        final int step = Math.max(1, total / PROGRESS_STEPS);
        final int[] done = { 0 };
        final List<K> throttled = new ArrayList<>();
        final ExecutorService executor = Executors.newFixedThreadPool(Math.min(workers, keys.size()));
        try {
            final Map<K, Future<V>> futures = new LinkedHashMap<>();
            for (K key : keys) {
                futures.put(key, executor.submit(() -> {
                    try {
                        return lookup.apply(key);
                    } finally {
                        if (missing.contains(key)) {
                            reportDownloaded(done, step, total, plural);
                        }
                    }
                }));
            }
            for (Map.Entry<K, Future<V>> entry : futures.entrySet()) {
                try {
                    final V value = entry.getValue().get();
                    if (value != null) {
                        results.put(entry.getKey(), value);
                    }
                } catch (ExecutionException e) {
                    if (e.getCause() instanceof LookupException failure && failure.isThrottled()) {
                        throttled.add(entry.getKey());
                    } else {
                        log.warn("Failed to look up " + description + " " + entry.getKey() + ": "
                                + (e.getCause() instanceof LookupException ? e.getCause().getMessage() : e.getCause()));
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new LookupException("Interrupted while looking up " + description, e);
                }
            }
        } finally {
            executor.shutdownNow();
        }
        if (!throttled.isEmpty()) {
            log.warn("The server refused " + throttled.size() + " of " + keys.size() + " " + plural
                    + " lookups because of the request rate (HTTP 403 or 429), even after retrying. The results are"
                    + " incomplete: run the scan again to download the missing answers (the others are cached), or"
                    + " use fewer workers. First refused: " + throttled.get(0));
        }
        return results;
    }

    /**
     * Reports in the order of the counts, whichever worker completes. It counts the lookups finished for the entries
     * that were not fresh in the cache, whatever the outcome: downloaded, failed, or answered from the last cached copy
     * when the download failed (that one is also reported by a warning).
     */
    private void reportDownloaded(final int[] done, final int step, final int total, final String plural) {
        synchronized (done) {
            final int count = ++done[0];
            if (count % step == 0 || count == total) {
                log.progress("  " + plural + ": " + count + "/" + total + " (" + count * 100 / total + "%)");
            }
        }
    }

    private static String plural(final String description) {
        return description.endsWith("y") ? description.substring(0, description.length() - 1) + "ies"
                : description + "s";
    }
}
