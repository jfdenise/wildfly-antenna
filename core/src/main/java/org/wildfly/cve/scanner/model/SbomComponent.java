/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

/**
 * A component of the scanned SBOM, flattened out of the CycloneDX component tree.
 * <p>
 * Text attributes are never {@code null}; a missing value is the empty string.
 *
 * @param bomRef the {@code bom-ref} of the component (falls back to its purl, then its name)
 * @param group the group (Maven group id or NPM scope), may be empty
 * @param name the name (Maven artifact id or NPM package)
 * @param version the version, may be empty
 * @param purl the package URL, may be empty
 * @param cpe the component's own CPE, may be empty
 * @param ecosystem the package ecosystem
 * @param location the location of the component in the scanned artifact, may be empty
 */
public record SbomComponent(String bomRef, String group, String name, String version, String purl, String cpe,
        Ecosystem ecosystem, String location) {

    public SbomComponent {
        bomRef = nonNull(bomRef);
        group = nonNull(group);
        name = nonNull(name);
        version = nonNull(version);
        purl = nonNull(purl);
        cpe = nonNull(cpe);
        location = nonNull(location);
    }

    /**
     * @return {@code group:name}, or only the name if there is no group
     */
    public String displayName() {
        return group.isEmpty() ? name : group + ":" + name;
    }

    private static String nonNull(final String value) {
        return value == null ? "" : value;
    }
}
