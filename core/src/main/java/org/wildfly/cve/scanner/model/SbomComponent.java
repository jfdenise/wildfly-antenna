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
 * @param shadedIn the name of the component this one is nested in (shaded or bundled into it), empty for a component
 *        of the top level
 */
public record SbomComponent(String bomRef, String group, String name, String version, String purl, String cpe,
        Ecosystem ecosystem, String location, String shadedIn) {

    public SbomComponent {
        bomRef = nonNull(bomRef);
        group = nonNull(group);
        name = nonNull(name);
        version = nonNull(version);
        purl = nonNull(purl);
        cpe = nonNull(cpe);
        location = nonNull(location);
        shadedIn = nonNull(shadedIn);
    }

    /**
     * A component of the top level.
     */
    public SbomComponent(final String bomRef, final String group, final String name, final String version,
            final String purl, final String cpe, final Ecosystem ecosystem, final String location) {
        this(bomRef, group, name, version, purl, cpe, ecosystem, location, "");
    }

    /**
     * @return {@code true} if the component is nested in another one, shaded or bundled into it
     */
    public boolean shaded() {
        return !shadedIn.isEmpty();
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
