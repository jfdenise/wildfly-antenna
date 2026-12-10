/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.sbom;

import java.util.List;

import org.cyclonedx.model.Bom;
import org.wildfly.cve.scanner.model.ProductCpe;
import org.wildfly.cve.scanner.model.SbomComponent;

/**
 * An SBOM read for scanning.
 *
 * @param bom the CycloneDX document
 * @param components all the components of the document, nested ones included
 * @param productCpes the product CPEs declared by the document
 */
public record ScannedSbom(Bom bom, List<SbomComponent> components, ProductCpes productCpes) {
}
