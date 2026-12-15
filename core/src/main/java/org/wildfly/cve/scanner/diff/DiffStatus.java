/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.diff;

import java.util.Locale;

/**
 * The status of a vulnerability when comparing two scans (baseline and target).
 */
public enum DiffStatus {
    /** Present in the baseline, but no longer present in the target (resolved by upgrade or removal). */
    FIXED,
    /** Not present in the baseline, but present in the target (introduced by upgrade or new dependency). */
    INTRODUCED,
    /** Present in both the baseline and the target (unresolved). */
    UNRESOLVED;

    /**
     * @return the lowercase label for display
     */
    public String label() {
        return name().toLowerCase(Locale.ROOT);
    }
}
