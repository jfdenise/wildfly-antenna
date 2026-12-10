/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.redhat;

import java.util.Set;

/**
 * The state of one product (and optionally one package) for a vulnerability, in a VEX document.
 *
 * @param productId the CSAF product id, {@code <product>:<package>}
 * @param cpe the CPE of the product, empty if unknown
 * @param packageNames the lower case names of the packages the product id refers to
 * @param state the state of the product
 * @param advisory the Red Hat advisory fixing the product, or {@code null}
 * @param fixedVersion the version of the Maven artifact fixing the vulnerability, or {@code null} if the entry is not a
 *        fixed Maven artifact
 */
public record VexEntry(String productId, String cpe, Set<String> packageNames, VexState state, String advisory,
        String fixedVersion) {
}
