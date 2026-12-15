/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.platform;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;

import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.platform.PlatformRules.Platform;
import org.wildfly.cve.scanner.platform.PlatformRules.Rule;
import org.wildfly.cve.scanner.util.Versions;

/**
 * The Jakarta EE platform detected from the components of a server or of a manifest.
 *
 * <p>
 * A server can be trimmed, so an artifact that is not present says nothing about the platform: it is neither a match
 * nor a mismatch. See {@link PlatformRules} and {@code /jakartaee-platforms.properties}.
 *
 * @param status the outcome
 * @param platform the platform, {@code null} unless the status is {@link Status#DETECTED}
 * @param matches the rules matching, per platform id, as {@code groupId:artifactId version}
 * @param mismatches the artifacts contradicting a platform, per platform id, as {@code groupId:artifactId versions}
 */
public record PlatformDetection(Status status, Platform platform, Map<String, List<String>> matches,
        Map<String, List<String>> mismatches) {

    /** The outcome of a detection. */
    public enum Status {
        /** Exactly one platform matches and none of its artifacts contradicts it. */
        DETECTED,
        /** No artifact of any platform is present. */
        UNKNOWN,
        /** The artifacts point to several platforms, or contradict the one they match. */
        CONFLICT
    }

    public PlatformDetection {
        matches = Map.copyOf(matches);
        mismatches = Map.copyOf(mismatches);
    }

    /**
     * @return the detected platform
     */
    public Optional<Platform> detected() {
        return Optional.ofNullable(platform);
    }

    /**
     * @return a short description for the display of a scan: the platform and the number of specification APIs it was
     *         detected from, or why it is unknown
     */
    public String summary() {
        return switch (status) {
            case DETECTED -> platform.name() + " (" + matches.get(platform.id()).size() + " of " + platform.rules().size()
                    + " specification APIs found)";
            case UNKNOWN -> "unknown, no Jakarta EE specification API found";
            case CONFLICT -> "ambiguous, the specification APIs found belong to several platforms (use -v for details)";
        };
    }

    /**
     * @return a one-line description, with the evidence
     */
    public String describe() {
        return switch (status) {
            case DETECTED -> platform.name() + " (" + matches.get(platform.id()).size() + " of " + platform.rules().size()
                    + " specification APIs: " + String.join(", ", matches.get(platform.id())) + ")";
            case UNKNOWN -> "Jakarta EE platform unknown (none of its specification APIs is present)";
            case CONFLICT -> "Jakarta EE platform ambiguous (matches " + matches + ", mismatches " + mismatches + ")";
        };
    }

    /**
     * @param components the components of a server, or the streams of a manifest, those shaded in another one being
     *        ignored
     * @param rules the rules
     * @return the detection
     */
    public static PlatformDetection detect(final Collection<SbomComponent> components, final PlatformRules rules) {
        final Map<String, TreeSet<String>> versions = new LinkedHashMap<>();
        for (SbomComponent component : components) {
            if (!component.shaded() && !component.version().isEmpty()) {
                versions.computeIfAbsent(component.displayName(), k -> new TreeSet<>(Versions::compare))
                        .add(component.version());
            }
        }
        final Map<String, List<String>> matches = new LinkedHashMap<>();
        final Map<String, List<String>> mismatches = new LinkedHashMap<>();
        final List<Platform> candidates = new ArrayList<>();
        boolean anyMatch = false;
        for (Platform platform : rules.platforms()) {
            final List<String> matched = new ArrayList<>();
            final List<String> contradicted = new ArrayList<>();
            for (Rule rule : platform.rules()) {
                final TreeSet<String> present = versions.get(rule.artifact());
                if (present == null) {
                    continue;
                }
                final Optional<String> inRange = present.stream().filter(rule.range()::contains).findFirst();
                if (inRange.isPresent()) {
                    matched.add(rule.artifact() + " " + inRange.get());
                } else {
                    contradicted.add(rule.artifact() + " " + String.join("/", present));
                }
            }
            if (!matched.isEmpty()) {
                matches.put(platform.id(), matched);
                anyMatch = true;
            }
            if (!contradicted.isEmpty()) {
                mismatches.put(platform.id(), contradicted);
            }
            if (matched.size() >= rules.minMatches() && contradicted.isEmpty()) {
                candidates.add(platform);
            }
        }
        if (candidates.size() == 1) {
            return new PlatformDetection(Status.DETECTED, candidates.get(0), matches, mismatches);
        }
        return new PlatformDetection(anyMatch ? Status.CONFLICT : Status.UNKNOWN, null, matches, mismatches);
    }
}
