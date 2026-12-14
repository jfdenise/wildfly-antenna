/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.jvm;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The version of an OpenJDK build, as numeric segments, the first being the feature release: {@code 21.0.7} is
 * {@code [21, 0, 7]}, {@code 25} is {@code [25]}.
 * <p>
 * Java 8 is written in two legacy ways, {@code 8u452} and {@code 1.8.0_452}, both of them are {@code [8, 0, 452]}. What
 * follows a {@code -} or a {@code +} ({@code -LTS}, {@code +6}, {@code -b09}) is not part of the version.
 */
public final class JvmVersion implements Comparable<JvmVersion> {

    private static final Pattern UPDATE = Pattern.compile("(\\d+)u(\\d+)");
    private static final Pattern LEGACY = Pattern.compile("1\\.(\\d+)\\.(\\d+)_(\\d+)");
    private static final Pattern DOTTED = Pattern.compile("\\d+(\\.\\d+)*");

    private final List<Integer> segments;

    private JvmVersion(final List<Integer> segments) {
        this.segments = segments;
    }

    /**
     * @param value a version such as {@code 21.0.7}, {@code 8u452}, {@code 1.8.0_452} or {@code 25}
     * @return the version, empty if the value is not one
     */
    public static Optional<JvmVersion> parse(final String value) {
        if (value == null) {
            return Optional.empty();
        }
        String version = value.trim();
        final int suffix = indexOfSuffix(version);
        if (suffix >= 0) {
            version = version.substring(0, suffix);
        }
        Matcher matcher = UPDATE.matcher(version);
        if (matcher.matches()) {
            return of(Integer.parseInt(matcher.group(1)), 0, Integer.parseInt(matcher.group(2)));
        }
        matcher = LEGACY.matcher(version);
        if (matcher.matches()) {
            return of(Integer.parseInt(matcher.group(1)), Integer.parseInt(matcher.group(2)),
                    Integer.parseInt(matcher.group(3)));
        }
        if (!DOTTED.matcher(version).matches()) {
            return Optional.empty();
        }
        final List<Integer> segments = new ArrayList<>();
        try {
            for (String segment : version.split("\\.")) {
                segments.add(Integer.parseInt(segment));
            }
        } catch (NumberFormatException e) {
            return Optional.empty();
        }
        // 1.8.0 is Java 8
        if (segments.size() > 1 && segments.get(0) == 1) {
            segments.remove(0);
        }
        return Optional.of(new JvmVersion(segments));
    }

    private static int indexOfSuffix(final String version) {
        final int dash = version.indexOf('-');
        final int plus = version.indexOf('+');
        if (dash < 0) {
            return plus;
        }
        return plus < 0 ? dash : Math.min(dash, plus);
    }

    private static Optional<JvmVersion> of(final int... segments) {
        final List<Integer> list = new ArrayList<>();
        for (int segment : segments) {
            list.add(segment);
        }
        return Optional.of(new JvmVersion(list));
    }

    /**
     * @return the feature release, {@code 21} for {@code 21.0.7}, {@code 8} for {@code 8u452}
     */
    public int feature() {
        return segments.get(0);
    }

    /**
     * @return the number of segments, {@code 5} for {@code 21.0.13.1.2}
     */
    public int size() {
        return segments.size();
    }

    /**
     * Compares the segments numerically, a missing segment being {@code 0}: {@code 25} equals {@code 25.0.0}, and
     * {@code 21.0.13.0.3} is above {@code 21.0.13}.
     */
    @Override
    public int compareTo(final JvmVersion other) {
        final int size = Math.max(segments.size(), other.segments.size());
        for (int i = 0; i < size; i++) {
            final int result = Integer.compare(segment(i), other.segment(i));
            if (result != 0) {
                return result;
            }
        }
        return 0;
    }

    private int segment(final int index) {
        return index < segments.size() ? segments.get(index) : 0;
    }

    @Override
    public boolean equals(final Object other) {
        return other instanceof JvmVersion && compareTo((JvmVersion) other) == 0;
    }

    @Override
    public int hashCode() {
        int end = segments.size();
        while (end > 1 && segments.get(end - 1) == 0) {
            end--;
        }
        return segments.subList(0, end).hashCode();
    }

    @Override
    public String toString() {
        return String.join(".", segments.stream().map(String::valueOf).toList());
    }
}
