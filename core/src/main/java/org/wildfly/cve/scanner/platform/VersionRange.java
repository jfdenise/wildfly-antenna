/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.platform;

import org.wildfly.cve.scanner.util.Versions;

/**
 * A range of versions written as a Maven interval: {@code [6.0,6.1)} is 6.0 (included) up to 6.1 (excluded),
 * {@code [6.0,)} has no upper bound, {@code [6.0]} is exactly 6.0.
 *
 * @param lower the lower bound, {@code null} for none
 * @param lowerInclusive whether the lower bound is part of the range
 * @param upper the upper bound, {@code null} for none
 * @param upperInclusive whether the upper bound is part of the range
 */
public record VersionRange(String lower, boolean lowerInclusive, String upper, boolean upperInclusive) {

    /**
     * @param text a Maven interval
     * @return the range
     * @throws IllegalArgumentException if the text is not an interval
     */
    public static VersionRange parse(final String text) {
        final String range = text.trim();
        if (range.length() < 3 || (range.charAt(0) != '[' && range.charAt(0) != '(')
                || (range.charAt(range.length() - 1) != ']' && range.charAt(range.length() - 1) != ')')) {
            throw new IllegalArgumentException("Invalid version range '" + text + "', expected a Maven interval such as [6.0,6.1)");
        }
        final boolean lowerInclusive = range.charAt(0) == '[';
        final boolean upperInclusive = range.charAt(range.length() - 1) == ']';
        final String body = range.substring(1, range.length() - 1);
        final int comma = body.indexOf(',');
        if (comma < 0) {
            final String exact = body.trim();
            if (exact.isEmpty() || !lowerInclusive || !upperInclusive) {
                throw new IllegalArgumentException("Invalid version range '" + text + "'");
            }
            return new VersionRange(exact, true, exact, true);
        }
        final String lower = blankToNull(body.substring(0, comma));
        final String upper = blankToNull(body.substring(comma + 1));
        if (lower == null && upper == null) {
            throw new IllegalArgumentException("Invalid version range '" + text + "', it has no bound");
        }
        if (lower != null && upper != null && Versions.compare(lower, upper) > 0) {
            throw new IllegalArgumentException("Invalid version range '" + text + "', the lower bound is above the upper one");
        }
        return new VersionRange(lower, lowerInclusive, upper, upperInclusive);
    }

    /**
     * @param version a version
     * @return whether the version is in the range
     */
    public boolean contains(final String version) {
        if (lower != null) {
            final int result = Versions.compare(version, lower);
            if (result < 0 || (result == 0 && !lowerInclusive)) {
                return false;
            }
        }
        if (upper != null) {
            final int result = Versions.compare(version, upper);
            return result < 0 || (result == 0 && upperInclusive);
        }
        return true;
    }

    private static String blankToNull(final String value) {
        final String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
