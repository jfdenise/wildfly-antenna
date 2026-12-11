/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.redhat;

import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.wildfly.cve.scanner.model.ProductCpe;

/**
 * The relevant content of a Red Hat CSAF VEX document for one CVE.
 *
 * @param cve the CVE identifier
 * @param entries the state of every product listed in the document
 * @param targetedPackages the lower case names of the packages the document is about
 * @param metadata the description, ratings and dates of the vulnerability
 */
public record VexDocument(String cve, List<VexEntry> entries, Set<String> targetedPackages, VexMetadata metadata) {

    private static final String[] PRODUCT_PREFIXES = { "eap8-", "eap7-", "eap-", "jboss-" };

    /**
     * Tells whether the document is about a package matching a component.
     *
     * @param group the component group, possibly empty
     * @param name the component name
     * @return {@code true} if one of the targeted packages is the component, compared case insensitively, with the
     *         {@code -}/{@code _} variants of its name and ignoring the Red Hat product prefixes of the package
     */
    public boolean targetsComponent(final String group, final String name) {
        final String componentName = name.toLowerCase(Locale.ROOT);
        final String componentGroup = group.toLowerCase(Locale.ROOT);
        final String fullName = componentGroup.isEmpty() ? componentName : componentGroup + ":" + componentName;
        final String dashed = componentName.replace('_', '-');
        final String underscored = componentName.replace('-', '_');
        for (String targeted : targetedPackages) {
            if (targeted.equals(componentName) || targeted.equals(fullName) || targeted.equals(underscored)
                    || targeted.equals(dashed)) {
                return true;
            }
            for (String prefix : PRODUCT_PREFIXES) {
                if (targeted.startsWith(prefix) && targeted.substring(prefix.length()).equals(componentName)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Selects the entries describing a component of a product.
     *
     * @param product the product, only the entries of its stream apply, see {@link ProductCpe#matches(String)}
     * @param componentName the component name
     * @return the entries of the product naming the component, or all the entries of the product if none names it
     */
    public List<VexEntry> entriesFor(final ProductCpe product, final String componentName) {
        final List<VexEntry> ofProduct = entries.stream().filter(e -> product.matches(e.cpe())).toList();
        final String lowerName = componentName.toLowerCase(Locale.ROOT);
        final List<VexEntry> own = ofProduct.stream().filter(e -> e.packageNames().contains(lowerName)).toList();
        return own.isEmpty() ? ofProduct : own;
    }

    /**
     * @param product the product
     * @return {@code true} if the document lists the stream of the product
     */
    public boolean tracksProduct(final ProductCpe product) {
        return entries.stream().anyMatch(e -> product.matches(e.cpe()));
    }
}
