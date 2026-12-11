/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A product CPE used to match Red Hat VEX statements, e.g.
 * {@code cpe:/a:redhat:jboss_enterprise_application_platform:8.1}.
 * <p>
 * Red Hat tracks packages per product stream ({@code ...:8.1}, possibly with a platform suffix such as
 * {@code ...:8.1::el9}). A VEX entry applies to this product if it is about the same stream, or about the bare major
 * version ({@code ...:8}) that some older documents use. The entries of another stream (e.g. {@code ...:8.0}) do not
 * apply, see {@link #matches(String)}.
 *
 * @param cpe the full CPE
 * @param packageCpe the CPE truncated to the major version
 * @param name a display name
 * @param layerPrefix if not {@code null}, the CPE only applies to components whose location contains this prefix
 */
public record ProductCpe(String cpe, String packageCpe, String name, String layerPrefix) {

    public static final String REDHAT_PREFIX = "cpe:/a:redhat:";

    private static final Pattern MAJOR_VERSION = Pattern.compile("^(.*:)(\\d+)(\\.\\d+)?$");

    public ProductCpe {
        Objects.requireNonNull(cpe, "cpe");
        Objects.requireNonNull(packageCpe, "packageCpe");
    }

    /**
     * Creates a product CPE, deriving the package CPE.
     *
     * @param cpe the full CPE
     * @param name a display name
     * @param layerPrefix an optional layer prefix, may be {@code null}
     * @return the product CPE
     */
    public static ProductCpe of(final String cpe, final String name, final String layerPrefix) {
        final Matcher m = MAJOR_VERSION.matcher(stream(cpe));
        final String packageCpe = m.matches() ? m.group(1) + m.group(2) : stream(cpe);
        return new ProductCpe(cpe, packageCpe, name, layerPrefix);
    }

    /**
     * Tells whether a VEX entry of a product applies to this product.
     *
     * @param entryCpe the CPE of the product of the VEX entry
     * @return {@code true} if the entry is about the same stream, ignoring the platform suffix, or about the bare
     *         major version. If this CPE has no minor version, any stream of the major version matches.
     */
    public boolean matches(final String entryCpe) {
        final String entryStream = stream(entryCpe);
        final String stream = stream(cpe);
        if (entryStream.equals(stream) || entryStream.equals(packageCpe)) {
            return true;
        }
        return stream.equals(packageCpe) && entryStream.startsWith(packageCpe + ".");
    }

    private static String stream(final String cpe) {
        final int suffix = cpe.indexOf("::");
        return suffix < 0 ? cpe : cpe.substring(0, suffix);
    }

    /**
     * @return {@code true} if this is a Red Hat CPE
     */
    public boolean isRedHat() {
        return cpe.startsWith(REDHAT_PREFIX);
    }
}
