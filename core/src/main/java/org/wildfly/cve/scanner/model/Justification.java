/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

/**
 * Justification of a {@link AnalysisState#NOT_AFFECTED} or deferred analysis.
 */
public enum Justification {
    CODE_NOT_REACHABLE,
    REQUIRES_CONFIGURATION,
    /** The vulnerability needs an environment the scanned product does not offer, such as the Security Manager. */
    REQUIRES_ENVIRONMENT
}
