/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.suppression;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.TextNode;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.cache.CacheBucket;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.http.JsonHttpClient;

/**
 * Locates and reads the suppressions of a scan: a local file, or an HTTPS URL.
 * <p>
 * A URL is always fetched, the rules expire and change. The last document fetched is cached, and used, with a warning,
 * when the URL cannot be reached. A failure to obtain the suppressions of a URL is never fatal, the scan then reports
 * every vulnerability. An unreadable local file is an error: it was asked for explicitly.
 */
public final class SuppressionsSource {

    /** The suppressions maintained for WildFly by the WildFly security team. */
    public static final String WILDFLY_DEFAULT = "https://raw.githubusercontent.com/wildfly-security/wildfly-sca-scanner/"
            + "main/suppressions/suppressions.yaml";

    private final JsonHttpClient http;
    private final ResponseCache cache;
    private final ScanLog log;

    public SuppressionsSource(final JsonHttpClient http, final ResponseCache cache, final ScanLog log) {
        this.http = http;
        this.cache = cache;
        this.log = log;
    }

    /**
     * @param source a file path or an {@code https://} URL
     * @param today the date used to ignore the expired rules
     * @return the suppressions, none if a URL could not be fetched and was never cached
     * @throws IllegalArgumentException if a local file cannot be read, or a document holds an invalid rule
     */
    public Suppressions load(final String source, final LocalDate today) {
        if (source.regionMatches(true, 0, "https://", 0, "https://".length())) {
            return loadUrl(source, today);
        }
        if (source.regionMatches(true, 0, "http://", 0, "http://".length())) {
            throw new IllegalArgumentException("Only HTTPS is supported: " + source);
        }
        try {
            return Suppressions.load(Path.of(source), today);
        } catch (IOException e) {
            throw new IllegalArgumentException("Failed to read the suppressions " + source + ": " + e.getMessage(), e);
        }
    }

    private Suppressions loadUrl(final String url, final LocalDate today) {
        String yaml = null;
        try {
            final Optional<String> fetched = http.getText(URI.create(url));
            if (fetched.isEmpty()) {
                log.warn("Suppressions not found at " + url);
            } else {
                yaml = fetched.get();
                cache.put(CacheBucket.SUPPRESSIONS, url, TextNode.valueOf(yaml));
            }
        } catch (LookupException | IllegalArgumentException e) {
            final Optional<JsonNode> cached = cache.get(CacheBucket.SUPPRESSIONS, url);
            if (cached.isPresent() && cached.get().isTextual()) {
                log.warn("Failed to fetch the suppressions (" + e.getMessage() + "), using the last copy fetched");
                yaml = cached.get().asText();
            } else {
                log.warn("Failed to fetch the suppressions, none is applied: " + e.getMessage());
            }
        }
        if (yaml == null) {
            return Suppressions.NONE;
        }
        try {
            return Suppressions.parse(yaml, url, today);
        } catch (IOException | IllegalArgumentException e) {
            log.warn("Invalid suppressions from " + url + ", none is applied: " + e.getMessage());
            return Suppressions.NONE;
        }
    }
}
