/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.osv;

import java.util.Objects;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.sbom.RedHatVersions;

/**
 * A package query sent to OSV.dev.
 * <p>
 * Maven packages are queried by coordinates and version (with the Red Hat build qualifier removed, since OSV only knows
 * the upstream versions). NPM packages are queried by their purl.
 */
public final class OsvQuery {

    private final String cacheKey;
    private final ObjectNode json;

    private OsvQuery(final String cacheKey, final ObjectNode json) {
        this.cacheKey = cacheKey;
        this.json = json;
    }

    /**
     * Creates the query for a component.
     *
     * @param component the component
     * @return the query, or {@code null} if the component ecosystem is not supported by OSV.dev
     */
    public static OsvQuery forComponent(final SbomComponent component) {
        switch (component.ecosystem()) {
            case NPM:
                return component.purl().startsWith("pkg:npm/") ? npm(component.purl()) : null;
            case MAVEN:
                return maven(component.displayName(), RedHatVersions.upstream(component.version()));
            default:
                return null;
        }
    }

    static OsvQuery maven(final String name, final String version) {
        final ObjectNode pkg = JsonNodeFactory.instance.objectNode();
        pkg.put("name", name);
        pkg.put("ecosystem", "Maven");
        final ObjectNode query = JsonNodeFactory.instance.objectNode();
        query.set("package", pkg);
        query.put("version", version);
        return new OsvQuery("Maven:" + name + "@" + version, query);
    }

    static OsvQuery npm(final String purl) {
        final ObjectNode pkg = JsonNodeFactory.instance.objectNode();
        pkg.put("purl", purl);
        final ObjectNode query = JsonNodeFactory.instance.objectNode();
        query.set("package", pkg);
        return new OsvQuery(purl, query);
    }

    /**
     * @return the key identifying this query in the response cache
     */
    public String cacheKey() {
        return cacheKey;
    }

    JsonNode toJson() {
        return json;
    }

    @Override
    public boolean equals(final Object o) {
        return o instanceof OsvQuery && cacheKey.equals(((OsvQuery) o).cacheKey);
    }

    @Override
    public int hashCode() {
        return Objects.hash(cacheKey);
    }

    @Override
    public String toString() {
        return cacheKey;
    }
}
