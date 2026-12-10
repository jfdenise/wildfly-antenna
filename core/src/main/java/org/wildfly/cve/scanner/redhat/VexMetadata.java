/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.redhat;

import java.time.Instant;
import java.util.List;

import org.wildfly.cve.scanner.model.SeverityRating;

/**
 * The descriptive part of a VEX document.
 *
 * @param summary the short description
 * @param description the long description
 * @param ratings the CVSS ratings published by Red Hat
 * @param cwes the CWE numbers
 * @param releaseDate the publication date, or {@code null}
 */
public record VexMetadata(String summary, String description, List<SeverityRating> ratings, List<Integer> cwes,
        Instant releaseDate) {

    static VexMetadata empty() {
        return new VexMetadata("", "", List.of(), List.of(), null);
    }
}
