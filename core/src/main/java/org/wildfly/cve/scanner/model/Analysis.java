/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

/**
 * Impact analysis of a vulnerability, derived from a Red Hat VEX statement.
 *
 * @param state the state
 * @param justification the justification, may be {@code null}
 * @param detail a human readable detail
 */
public record Analysis(AnalysisState state, Justification justification, String detail) {

    /**
     * Combines the analyses of the same vulnerability for two components. The vulnerability is only as resolved as
     * its least resolved component: {@link AnalysisState#IN_TRIAGE} wins over {@link AnalysisState#RESOLVED}, which
     * wins over {@link AnalysisState#NOT_AFFECTED}. On a tie this analysis is kept.
     *
     * @param other the other analysis, may be {@code null}
     * @return the analysis to retain
     */
    public Analysis mergedWith(final Analysis other) {
        if (other == null) {
            return this;
        }
        return rank(other.state) > rank(state) ? other : this;
    }

    private static int rank(final AnalysisState state) {
        switch (state) {
            case IN_TRIAGE:
                return 2;
            case RESOLVED:
                return 1;
            default:
                return 0;
        }
    }
}
