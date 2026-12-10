/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

/**
 * A Red Hat errata advisory fixing a vulnerability.
 *
 * @param title the advisory identifier, e.g. {@code RHSA-2026:1234}
 * @param url the advisory URL
 */
public record Advisory(String title, String url) {

    /**
     * @param id the advisory identifier, e.g. {@code RHSA-2026:1234}
     * @return the advisory
     */
    public static Advisory of(final String id) {
        return new Advisory(id, "https://access.redhat.com/errata/" + id);
    }
}
