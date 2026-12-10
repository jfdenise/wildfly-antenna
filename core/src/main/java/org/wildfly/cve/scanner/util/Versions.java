/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.util;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Compares the versions of Maven and NPM artifacts, e.g. {@code 2.4.4.Final}, {@code 2.18.11.redhat-00001} or
 * {@code 1.0.0-beta.1}.
 * <p>
 * A version is split in numeric and textual tokens. Numbers are compared numerically, and are newer than any text at
 * the same position. Texts are ordered as in Maven ({@code alpha < beta < milestone < rc < snapshot < release}), a text
 * that is not a known qualifier, such as {@code redhat}, being newer than the release. A missing token counts as
 * {@code 0}, or as the release when it is compared to a text.
 */
public final class Versions {

    private static final Pattern TOKEN = Pattern.compile("\\d+|[A-Za-z]+");
    private static final int RELEASE = 5;

    private Versions() {
    }

    /**
     * Compares two versions.
     *
     * @param first a version
     * @param second a version
     * @return a negative number, zero or a positive number if {@code first} is older, as old as or newer than
     *         {@code second}
     */
    public static int compare(final String first, final String second) {
        final List<String> a = tokens(first);
        final List<String> b = tokens(second);
        for (int i = 0; i < Math.max(a.size(), b.size()); i++) {
            final int result = compareToken(i < a.size() ? a.get(i) : null, i < b.size() ? b.get(i) : null);
            if (result != 0) {
                return result;
            }
        }
        return 0;
    }

    private static List<String> tokens(final String version) {
        final List<String> tokens = new ArrayList<>();
        final Matcher matcher = TOKEN.matcher(version);
        while (matcher.find()) {
            tokens.add(matcher.group());
        }
        return tokens;
    }

    private static boolean isNumber(final String token) {
        return Character.isDigit(token.charAt(0));
    }

    /** A {@code null} token is a missing one. */
    private static int compareToken(final String first, final String second) {
        if (first == null) {
            return -compareToken(second, null);
        }
        if (second == null) {
            return isNumber(first) ? new BigInteger(first).signum() : Integer.compare(rank(first), RELEASE);
        }
        if (isNumber(first) && isNumber(second)) {
            return new BigInteger(first).compareTo(new BigInteger(second));
        }
        if (isNumber(first)) {
            return 1;
        }
        if (isNumber(second)) {
            return -1;
        }
        return Integer.compare(rank(first), rank(second));
    }

    private static int rank(final String qualifier) {
        switch (qualifier.toLowerCase(Locale.ROOT)) {
            case "alpha":
            case "a":
                return 0;
            case "beta":
            case "b":
                return 1;
            case "milestone":
            case "m":
                return 2;
            case "rc":
            case "cr":
                return 3;
            case "snapshot":
                return 4;
            case "final":
            case "ga":
            case "release":
                return RELEASE;
            default:
                // Unknown qualifiers, such as redhat or sp, are newer than the release
                return RELEASE + 1;
        }
    }
}
