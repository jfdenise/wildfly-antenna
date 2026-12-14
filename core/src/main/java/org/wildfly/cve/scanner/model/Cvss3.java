/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Computes the base score of a CVSS 3.0 or 3.1 vector, following the FIRST specification.
 */
public final class Cvss3 {

    private Cvss3() {
    }

    /**
     * Computes the base score of a vector.
     *
     * @param vector the vector, such as {@code CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N}, may be {@code null}
     * @return the base score between 0 and 10, empty if the vector is not a valid CVSS 3.x vector
     */
    public static Optional<Double> baseScore(final String vector) {
        if (vector == null || !(vector.startsWith("CVSS:3.1/") || vector.startsWith("CVSS:3.0/"))) {
            return Optional.empty();
        }
        final Map<String, String> metrics = new HashMap<>();
        for (String part : vector.substring(vector.indexOf('/') + 1).split("/")) {
            final int colon = part.indexOf(':');
            if (colon <= 0) {
                return Optional.empty();
            }
            metrics.put(part.substring(0, colon), part.substring(colon + 1));
        }
        final String scope = metrics.get("S");
        if (!"U".equals(scope) && !"C".equals(scope)) {
            return Optional.empty();
        }
        final boolean changed = "C".equals(scope);
        final Double av = weight(metrics.get("AV"), "N", 0.85, "A", 0.62, "L", 0.55, "P", 0.2);
        final Double ac = weight(metrics.get("AC"), "L", 0.77, "H", 0.44);
        final Double pr = weight(metrics.get("PR"), "N", 0.85, "L", changed ? 0.68 : 0.62, "H", changed ? 0.5 : 0.27);
        final Double ui = weight(metrics.get("UI"), "N", 0.85, "R", 0.62);
        final Double c = weight(metrics.get("C"), "H", 0.56, "L", 0.22, "N", 0.0);
        final Double i = weight(metrics.get("I"), "H", 0.56, "L", 0.22, "N", 0.0);
        final Double a = weight(metrics.get("A"), "H", 0.56, "L", 0.22, "N", 0.0);
        if (av == null || ac == null || pr == null || ui == null || c == null || i == null || a == null) {
            return Optional.empty();
        }
        final double iss = 1 - (1 - c) * (1 - i) * (1 - a);
        final double impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
        if (impact <= 0) {
            return Optional.of(0.0);
        }
        final double exploitability = 8.22 * av * ac * pr * ui;
        final double raw = changed ? 1.08 * (impact + exploitability) : impact + exploitability;
        return Optional.of(roundUp(Math.min(raw, 10)));
    }

    /**
     * Gives the qualitative severity of a score, as defined by CVSS.
     *
     * @param score the base score
     * @return the severity
     */
    public static Severity severity(final double score) {
        if (score <= 0) {
            return Severity.NONE;
        }
        if (score < 4.0) {
            return Severity.LOW;
        }
        if (score < 7.0) {
            return Severity.MEDIUM;
        }
        return score < 9.0 ? Severity.HIGH : Severity.CRITICAL;
    }

    private static Double weight(final String value, final Object... options) {
        for (int i = 0; i < options.length; i += 2) {
            if (options[i].equals(value)) {
                return (Double) options[i + 1];
            }
        }
        return null;
    }

    /** The roundup function of CVSS 3.1, which avoids floating point artifacts. */
    private static double roundUp(final double value) {
        final long scaled = Math.round(value * 100000);
        if (scaled % 10000 == 0) {
            return scaled / 100000.0;
        }
        return (Math.floor(scaled / 10000.0) + 1) / 10.0;
    }
}
