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
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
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
 * The document is a YAML map {@code mappings: "groupId:artifactId": "vendor:product"}. Every key is an actual groupId
 * and artifactId, a wildcard is rejected: the version looked up is the one of the artifact, so an artifact versioned on
 * its own that joins a family later must not be mapped by accident. The value may end with a target software,
 * {@code "vendor:product:java"}, for a CPE that is shared by several languages: NVD then ignores the entries that name
 * another language. A default mapping is bundled with the scanner.
 * <p>
 * Two more sections record what was decided about the artifacts that are not mapped, the scanner ignores them:
 * {@code notMapped: "groupId:artifactId": "reason"} for an artifact looked at and deliberately left out, and
 * {@code toCheck: "groupId:artifactId": "vendor:product, ..."} for an artifact with candidate products that nobody has
 * confirmed. An artifact is in at most one of the three sections.
 */
public final class CpeMappings {

    /** The mapping bundled with the scanner. */
    public static final String BUNDLED = "/cpe-mappings.yaml";

    /** The section of the mapped artifacts. */
    public static final String MAPPINGS = "mappings";
    /** The section of the artifacts looked at and deliberately not mapped, with the reason. */
    public static final String NOT_MAPPED = "notMapped";
    /** The section of the artifacts with candidate products that nobody has confirmed. */
    public static final String TO_CHECK = "toCheck";

    private static final YAMLMapper MAPPER = new YAMLMapper();
    /** A CPE vendor or product, in which a {@code +} is written {@code \+} as in a CPE name. */
    private static final String CPE_PART = "(?:[a-z0-9_.\\-+]|\\\\\\+)+";
    private static final Pattern VENDOR_PRODUCT = Pattern.compile(CPE_PART + ":" + CPE_PART + "(?::" + CPE_PART + ")?");
    private static final Pattern CPE_VERSION = Pattern.compile("[a-z0-9._\\-]+");
    private static final Pattern RELEASE_SUFFIX = Pattern.compile("[.-](final|ga|release)$", Pattern.CASE_INSENSITIVE);

    private final Map<String, String> mappings;
    private final Map<String, String> notMapped;
    private final Map<String, String> toCheck;

    private CpeMappings(final Map<String, String> mappings, final Map<String, String> notMapped,
            final Map<String, String> toCheck) {
        this.mappings = mappings;
        this.notMapped = notMapped;
        this.toCheck = toCheck;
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
        final JsonNode root = MAPPER.readTree(yaml);
        final Map<String, String> mappings = section(root.path(MAPPINGS), origin, true);
        final Map<String, String> notMapped = section(root.path(NOT_MAPPED), origin, false);
        final Map<String, String> toCheck = section(root.path(TO_CHECK), origin, false);
        for (String key : notMapped.keySet()) {
            requireSingleSection(key, MAPPINGS, mappings, NOT_MAPPED, origin);
        }
        for (String key : toCheck.keySet()) {
            requireSingleSection(key, MAPPINGS, mappings, TO_CHECK, origin);
            requireSingleSection(key, NOT_MAPPED, notMapped, TO_CHECK, origin);
        }
        return new CpeMappings(mappings, notMapped, toCheck);
    }

    private static Map<String, String> section(final JsonNode document, final String origin, final boolean products) {
        final Map<String, String> entries = new HashMap<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = document.fields(); it.hasNext();) {
            final Map.Entry<String, JsonNode> entry = it.next();
            final String key = entry.getKey();
            final String value = entry.getValue().asText();
            if (key.contains("*")) {
                throw new IllegalArgumentException("Invalid CPE mapping in " + origin + ": \"" + key
                        + "\": a wildcard is not accepted, list every groupId:artifactId");
            }
            if (!key.contains(":") || (products ? !VENDOR_PRODUCT.matcher(value).matches() : value.isBlank())) {
                throw new IllegalArgumentException("Invalid CPE mapping in " + origin + ": \"" + key + "\": \"" + value
                        + "\" (expected \"groupId:artifactId\": " + (products ? "\"vendor:product\")" : "a text)"));
            }
            entries.put(key, value);
        }
        return entries;
    }

    private static void requireSingleSection(final String key, final String other, final Map<String, String> otherEntries,
            final String section, final String origin) {
        if (otherEntries.containsKey(key)) {
            throw new IllegalArgumentException("Invalid CPE mapping in " + origin + ": \"" + key + "\" is in both "
                    + other + " and " + section);
        }
    }

    /**
     * @return the entries, {@code "groupId:artifactId"} to {@code "vendor:product"} (with an optional third part, the
     *         target software), as listed in the document
     */
    public Map<String, String> entries() {
        return Collections.unmodifiableMap(mappings);
    }

    /**
     * @return the artifacts looked at and deliberately not mapped, {@code "groupId:artifactId"} to the reason
     */
    public Map<String, String> notMapped() {
        return Collections.unmodifiableMap(notMapped);
    }

    /**
     * @return the artifacts that have candidate products nobody has confirmed, {@code "groupId:artifactId"} to the
     *         candidates, {@code "vendor:product"} separated by commas. The scanner does not use them.
     */
    public Map<String, String> toCheck() {
        return Collections.unmodifiableMap(toCheck);
    }

    /**
     * @return {@code true} if nothing is mapped
     */
    public boolean isEmpty() {
        return mappings.isEmpty();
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
        return Optional.ofNullable(mappings.get(component.displayName())).map(value -> {
            final String[] parts = value.split(":");
            final String targetSw = parts.length > 2 ? parts[2] : "*";
            return "cpe:2.3:a:" + parts[0] + ":" + parts[1] + ":" + version + ":*:*:*:*:" + targetSw + ":*:*";
        });
    }
}
