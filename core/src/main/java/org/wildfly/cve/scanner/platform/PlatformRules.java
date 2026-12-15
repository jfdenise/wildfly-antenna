/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.platform;

import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.wildfly.cve.scanner.util.Versions;

/**
 * The rules telling which Jakarta EE platform components belong to, read from a properties file, see
 * {@code /jakartaee-platforms.properties} for the format.
 *
 * @param minMatches how many rules of a platform must match for it to be detected
 * @param platforms the platforms, the most recent first
 */
public record PlatformRules(int minMatches, List<Platform> platforms) {

    /** The rules bundled with the scanner. */
    public static final String BUNDLED = "/jakartaee-platforms.properties";

    private static final String MIN_MATCHES = "min-matches";
    private static final Pattern KEY = Pattern.compile("platform\\.([^.]+(?:\\.[0-9]+)*)\\.(name|rule\\.(.+))");
    private static final Pattern RULE = Pattern.compile("([^:\\s]+):([^:\\s]+)\\s+(\\S+)");

    public PlatformRules {
        platforms = List.copyOf(platforms);
    }

    /**
     * A Jakarta EE platform and the rules that recognize it.
     *
     * @param id the platform, e.g. {@code 11}
     * @param name its display name, e.g. {@code Jakarta EE 11}
     * @param rules its rules
     */
    public record Platform(String id, String name, List<Rule> rules) {

        public Platform {
            rules = List.copyOf(rules);
        }
    }

    /**
     * An artifact and the versions of it that belong to a platform.
     *
     * @param label the name of the rule
     * @param group the group id of the artifact
     * @param name the artifact id
     * @param range the versions that belong to the platform
     */
    public record Rule(String label, String group, String name, VersionRange range) {

        /**
         * @return {@code groupId:artifactId}
         */
        public String artifact() {
            return group + ":" + name;
        }
    }

    /**
     * @return the rules bundled with the scanner
     */
    public static PlatformRules bundled() {
        try (InputStream in = PlatformRules.class.getResourceAsStream(BUNDLED)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource " + BUNDLED);
            }
            return parse(new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8), BUNDLED);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read " + BUNDLED + ": " + e.getMessage(), e);
        }
    }

    /**
     * @param text the content of a properties file
     * @param source where the text comes from, for the error messages
     * @return the rules
     * @throws IllegalArgumentException if the content is invalid
     */
    public static PlatformRules parse(final String text, final String source) {
        final Properties properties = new Properties();
        try {
            properties.load(new StringReader(text));
        } catch (IOException e) {
            throw new IllegalArgumentException("Invalid rules " + source + ": " + e.getMessage(), e);
        }
        final int minMatches = minMatches(properties, source);

        final Map<String, String> names = new TreeMap<>(Versions::compare);
        final Map<String, List<Rule>> rules = new TreeMap<>(Versions::compare);
        for (String key : properties.stringPropertyNames()) {
            if (key.equals(MIN_MATCHES)) {
                continue;
            }
            final Matcher matcher = KEY.matcher(key);
            if (!matcher.matches()) {
                throw new IllegalArgumentException("Invalid rules " + source + ": unexpected key '" + key + "'");
            }
            final String id = matcher.group(1);
            final String value = properties.getProperty(key).trim();
            if (matcher.group(3) == null) {
                names.put(id, value);
            } else {
                rules.computeIfAbsent(id, i -> new ArrayList<>()).add(rule(matcher.group(3), value, key, source));
            }
        }
        final List<Platform> platforms = new ArrayList<>();
        for (String id : rules.keySet()) {
            if (!names.containsKey(id)) {
                throw new IllegalArgumentException("Invalid rules " + source + ": platform " + id + " has no name");
            }
            final List<Rule> list = rules.get(id);
            if (list.size() < minMatches) {
                throw new IllegalArgumentException("Invalid rules " + source + ": platform " + id + " has " + list.size()
                        + " rules, fewer than " + MIN_MATCHES + "=" + minMatches);
            }
            list.sort(Comparator.comparing(Rule::label));
            platforms.add(new Platform(id, names.get(id), list));
        }
        for (String id : names.keySet()) {
            if (!rules.containsKey(id)) {
                throw new IllegalArgumentException("Invalid rules " + source + ": platform " + id + " has no rule");
            }
        }
        if (platforms.isEmpty()) {
            throw new IllegalArgumentException("Invalid rules " + source + ": no platform");
        }
        // The most recent platform first
        platforms.sort((a, b) -> Versions.compare(b.id(), a.id()));
        return new PlatformRules(minMatches, platforms);
    }

    private static int minMatches(final Properties properties, final String source) {
        final String value = properties.getProperty(MIN_MATCHES);
        if (value == null) {
            throw new IllegalArgumentException("Invalid rules " + source + ": missing " + MIN_MATCHES);
        }
        try {
            final int minMatches = Integer.parseInt(value.trim());
            if (minMatches < 1) {
                throw new NumberFormatException(value);
            }
            return minMatches;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid rules " + source + ": " + MIN_MATCHES + " must be a positive number, got '"
                    + value + "'", e);
        }
    }

    private static Rule rule(final String label, final String value, final String key, final String source) {
        final Matcher matcher = RULE.matcher(value);
        if (!matcher.matches()) {
            throw new IllegalArgumentException("Invalid rules " + source + ": " + key + " must be 'groupId:artifactId range', got '"
                    + value + "'");
        }
        try {
            return new Rule(label, matcher.group(1), matcher.group(2), VersionRange.parse(matcher.group(3)));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid rules " + source + ": " + key + ": " + e.getMessage(), e);
        }
    }
}
