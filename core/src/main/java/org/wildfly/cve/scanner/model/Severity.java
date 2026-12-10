/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

import java.util.Locale;

/**
 * Qualitative severity of a vulnerability rating.
 */
public enum Severity {
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW,
    INFO,
    NONE,
    UNKNOWN;

    /**
     * Parses a severity label as published by OSV.dev ({@code MODERATE}, {@code HIGH}, ...) or Red Hat.
     *
     * @param label the label, may be {@code null}
     * @return the severity, {@link #UNKNOWN} if the label is not recognized
     */
    public static Severity fromLabel(final String label) {
        if (label == null) {
            return UNKNOWN;
        }
        switch (label.trim().toLowerCase(Locale.ROOT)) {
            case "critical":
                return CRITICAL;
            case "high":
            case "important":
                return HIGH;
            case "medium":
            case "moderate":
                return MEDIUM;
            case "low":
                return LOW;
            case "info":
                return INFO;
            case "none":
                return NONE;
            default:
                return UNKNOWN;
        }
    }
}
