/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.nvd;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.http.JsonHttpClient;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.sbom.RedHatVersions;

/**
 * The curated mapping of Maven artifacts to the CPE NVD uses for them, used to ask NVD about the artifacts OSV.dev knows
 * nothing about.
 * <p>
 * The document is a YAML map {@code mappings: "groupId:artifactId": "vendor:product"}. A key ending with {@code *}
 * matches every artifact starting with the key, an exact key wins over a prefix and a longer prefix over a shorter one.
 * A default mapping is bundled with the scanner.
 */
public final class CpeMappings {

    /** The mapping bundled with the scanner. */
    public static final String BUNDLED = "/cpe-mappings.yaml";

    private static final YAMLMapper MAPPER = new YAMLMapper();
    private static final Pattern VENDOR_PRODUCT = Pattern.compile("[a-z0-9_.\\-+]+:[a-z0-9_.\\-+]+");
    private static final Pattern CPE_VERSION = Pattern.compile("[a-z0-9._\\-]+");
    private static final Pattern RELEASE_SUFFIX = Pattern.compile("[.-](final|ga|release)$", Pattern.CASE_INSENSITIVE);

    private final Map<String, String> exact;
    private final List<Map.Entry<String, String>> prefixes;

    private CpeMappings(final Map<String, String> exact, final List<Map.Entry<String, String>> prefixes) {
        this.exact = exact;
        this.prefixes = prefixes;
    }

    /**
     * @return the mapping bundled with the scanner
     */
    public static CpeMappings bundled() {
        try (InputStream in = CpeMappings.class.getResourceAsStream(BUNDLED)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource " + BUNDLED);
            }
            return parse(new String(in.readAllBytes(), StandardCharsets.UTF_8), BUNDLED);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read " + BUNDLED + ": " + e.getMessage(), e);
        }
    }

    /**
     * Loads a mapping chosen by the user.
     *
     * @param source a file path or an {@code https://} URL, {@code null} for the bundled mapping
     * @param http the client fetching a URL
     * @param log the log receiving the warnings
     * @return the mapping. A URL that cannot be fetched, or holds an invalid document, is reported and the bundled
     *         mapping is used.
     * @throws IllegalArgumentException if a local file cannot be read or is invalid
     */
    public static CpeMappings load(final String source, final JsonHttpClient http, final ScanLog log) {
        if (source == null) {
            return bundled();
        }
        if (source.regionMatches(true, 0, "https://", 0, "https://".length())) {
            try {
                final Optional<String> text = http.getText(URI.create(source));
                if (text.isPresent()) {
                    return parse(text.get(), source);
                }
                log.warn("CPE mappings not found at " + source + ", using the bundled ones");
            } catch (LookupException | IllegalArgumentException | IOException e) {
                log.warn("Failed to load the CPE mappings from " + source + ", using the bundled ones: " + e.getMessage());
            }
            return bundled();
        }
        if (source.regionMatches(true, 0, "http://", 0, "http://".length())) {
            throw new IllegalArgumentException("Only HTTPS is supported: " + source);
        }
        try {
            return parse(Files.readString(Path.of(source)), source);
        } catch (IOException e) {
            throw new IllegalArgumentException("Failed to read the CPE mappings " + source + ": " + e.getMessage(), e);
        }
    }

    /**
     * Parses a mapping document.
     *
     * @param yaml the document
     * @param origin where it comes from, for messages
     * @return the mapping
     * @throws IOException if the document is not YAML
     * @throws IllegalArgumentException if an entry is invalid
     */
    public static CpeMappings parse(final String yaml, final String origin) throws IOException {
        final JsonNode mappings = MAPPER.readTree(yaml).path("mappings");
        final Map<String, String> exact = new HashMap<>();
        final List<Map.Entry<String, String>> prefixes = new ArrayList<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = mappings.fields(); it.hasNext();) {
            final Map.Entry<String, JsonNode> entry = it.next();
            final String key = entry.getKey();
            final String value = entry.getValue().asText();
            if (!key.contains(":") || !VENDOR_PRODUCT.matcher(value).matches()) {
                throw new IllegalArgumentException("Invalid CPE mapping in " + origin + ": \"" + key + "\": \"" + value
                        + "\" (expected \"groupId:artifactId\": \"vendor:product\")");
            }
            if (key.endsWith("*")) {
                prefixes.add(Map.entry(key.substring(0, key.length() - 1), value));
            } else {
                exact.put(key, value);
            }
        }
        prefixes.sort(Comparator.comparingInt((Map.Entry<String, String> e) -> e.getKey().length()).reversed());
        return new CpeMappings(exact, prefixes);
    }

    /**
     * @return {@code true} if nothing is mapped
     */
    public boolean isEmpty() {
        return exact.isEmpty() && prefixes.isEmpty();
    }

    /**
     * Finds the CPE of a component: a Maven component that is not a Red Hat build, with a version NVD can be asked about.
     * The version is the upstream one, without a release qualifier ({@code 2.4.4.Final} is {@code 2.4.4}), as NVD
     * writes it.
     *
     * @param component the component
     * @return the CPE name of the component version, empty if the component is not mapped
     */
    public Optional<String> resolve(final SbomComponent component) {
        if (component.ecosystem() != org.wildfly.cve.scanner.model.Ecosystem.MAVEN || component.group().isEmpty()
                || RedHatVersions.hasQualifier(component.version())) {
            return Optional.empty();
        }
        final String version = RELEASE_SUFFIX.matcher(component.version().toLowerCase(java.util.Locale.ROOT))
                .replaceFirst("");
        if (!CPE_VERSION.matcher(version).matches()) {
            return Optional.empty();
        }
        final String name = component.displayName();
        String vendorProduct = exact.get(name);
        if (vendorProduct == null) {
            vendorProduct = prefixes.stream().filter(e -> name.startsWith(e.getKey())).map(Map.Entry::getValue)
                    .findFirst().orElse(null);
        }
        return Optional.ofNullable(vendorProduct).map(vp -> "cpe:2.3:a:" + vp + ":" + version + ":*:*:*:*:*:*:*");
    }
}
