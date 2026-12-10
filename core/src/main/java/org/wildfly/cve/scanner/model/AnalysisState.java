/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

/**
 * Impact analysis state of a vulnerability for the scanned product.
 */
public enum AnalysisState {
    /** The vulnerability is fixed in the scanned product. */
    RESOLVED,
    /** The product is not affected. */
    NOT_AFFECTED,
    /** The vulnerability is affected, deferred, or being investigated. */
    IN_TRIAGE
}
