/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.redhat;

/**
 * The state of a product with respect to a vulnerability, as published by Red Hat in a VEX document.
 */
public enum VexState {
    FIXED("fixed"),
    NOT_AFFECTED("not affected"),
    UNDER_INVESTIGATION("under investigation"),
    WILL_NOT_FIX("will not fix"),
    OUT_OF_SUPPORT_SCOPE("out of support scope"),
    FIX_DEFERRED("fix deferred"),
    AFFECTED("affected"),
    OTHER("other");

    private final String label;

    VexState(final String label) {
        this.label = label;
    }

    /**
     * @return the label used in the human readable analysis detail
     */
    public String label() {
        return label;
    }
}
