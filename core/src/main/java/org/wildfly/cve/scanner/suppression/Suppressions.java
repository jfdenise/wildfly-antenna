/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.suppression;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.util.Json;

/**
 * The vulnerabilities triaged as not affecting the scanned components, read from a suppressions file such as the one
 * of <a href="https://github.com/wildfly-security/wildfly-sca-scanner/blob/main/suppressions/suppressions.yaml">
 * wildfly-sca-scanner</a>.
 * <p>
 * Of the file, only the rules listing vulnerabilities ({@code suppress.cves} or {@code suppress.vulnerability-names})
 * are used. Rules correcting the CPE of a component (and listing {@code suppress.cpes}) are ignored, the scanner does
 * not match components by CPE. A rule applies to a component when its {@code match.package-url} matches the package URL
 * of the component and its {@code match.file-path} matches the location of the component. A rule is ignored once its
 * {@code until} date is past.
 */
public final class Suppressions {

    /** No suppression. */
    public static final Suppressions NONE = new Suppressions(List.of(), 0);

    private static final YAMLMapper MAPPER = new YAMLMapper();

    private final List<Suppression> rules;
    private final int expired;

    private Suppressions(final List<Suppression> rules, final int expired) {
        this.rules = rules;
        this.expired = expired;
    }

    /**
     * Reads a suppressions file, ignoring the rules that are expired today.
     *
     * @param file the YAML file
     * @return the suppressions
     * @throws IOException if the file cannot be read as YAML
     * @throws IllegalArgumentException if a rule is invalid
     */
    public static Suppressions load(final Path file) throws IOException {
        return load(file, LocalDate.now());
    }

    /**
     * Reads a suppressions file.
     *
     * @param file the YAML file
     * @param today the date used to ignore the expired rules
     * @return the suppressions
     * @throws IOException if the file cannot be read as YAML
     * @throws IllegalArgumentException if a rule is invalid
     */
    public static Suppressions load(final Path file, final LocalDate today) throws IOException {
        return parse(Files.readString(file), file.toString(), today);
    }

    /**
     * Reads the content of a suppressions file.
     *
     * @param yaml the YAML document
     * @param source where the document comes from, used in error messages
     * @param today the date used to ignore the expired rules
     * @return the suppressions
     * @throws IOException if the document is not valid YAML
     * @throws IllegalArgumentException if a rule is invalid
     */
    public static Suppressions parse(final String yaml, final String source, final LocalDate today) throws IOException {
        final JsonNode root = MAPPER.readTree(yaml);
        final List<Suppression> active = new ArrayList<>();
        int expired = 0;
        for (JsonNode node : root.path("suppressions")) {
            final Suppression rule = parseRule(node, source);
            if (rule == null) {
                continue;
            }
            if (rule.isExpired(today)) {
                expired++;
            } else {
                active.add(rule);
            }
        }
        return new Suppressions(List.copyOf(active), expired);
    }

    private static Suppression parseRule(final JsonNode node, final String source) {
        final Set<String> vulnerabilities = new TreeSet<>();
        final JsonNode suppress = node.path("suppress");
        Json.strings(suppress, "cves").forEach(v -> vulnerabilities.add(v.trim().toUpperCase(Locale.ROOT)));
        Json.strings(suppress, "vulnerability-names").forEach(v -> vulnerabilities.add(v.trim().toUpperCase(Locale.ROOT)));
        if (vulnerabilities.isEmpty()) {
            return null;
        }
        final String id = Json.text(node, "id");
        final Pattern purl = pattern(node.path("match"), "package-url", id, source);
        final Pattern filePath = pattern(node.path("match"), "file-path", id, source);
        if (purl == null && filePath == null) {
            throw new IllegalArgumentException("Suppression '" + id + "' in " + source
                    + " matches nothing: it needs a match.package-url or a match.file-path");
        }
        final String until = Json.text(node, "until");
        try {
            return new Suppression(id, purl, filePath, Set.copyOf(vulnerabilities),
                    until.isEmpty() ? null : LocalDate.parse(until));
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("Suppression '" + id + "' in " + source + " has an invalid until date '"
                    + until + "', expected yyyy-MM-dd", e);
        }
    }

    private static Pattern pattern(final JsonNode match, final String field, final String id, final String source) {
        final String regex = Json.text(match, field);
        if (regex.isEmpty()) {
            return null;
        }
        try {
            return Pattern.compile(regex);
        } catch (PatternSyntaxException e) {
            throw new IllegalArgumentException("Suppression '" + id + "' in " + source + " has an invalid " + field
                    + " expression: " + e.getDescription(), e);
        }
    }

    /**
     * @return the number of rules that apply
     */
    public int size() {
        return rules.size();
    }

    /**
     * @return the number of rules ignored because their {@code until} date is past
     */
    public int expired() {
        return expired;
    }

    /**
     * @return whether there is no rule to apply
     */
    public boolean isEmpty() {
        return rules.isEmpty();
    }

    /**
     * Looks for a rule suppressing a vulnerability on a component.
     *
     * @param component the component
     * @param vulnerabilityIds the ids the vulnerability is known by (OSV id, CVE aliases)
     * @return the id of the first rule suppressing it, empty if it is not suppressed
     */
    public Optional<String> find(final SbomComponent component, final Collection<String> vulnerabilityIds) {
        final List<String> ids = vulnerabilityIds.stream().map(v -> v.toUpperCase(Locale.ROOT)).toList();
        return rules.stream().filter(r -> r.suppresses(component, ids)).map(Suppression::id).findFirst();
    }
}
