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
 * Red Hat tracks packages per product stream; the {@link #packageCpe() package CPE} is the CPE truncated to the
 * major version ({@code ...:8}) that VEX entries are matched against.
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
        final Matcher m = MAJOR_VERSION.matcher(cpe);
        final String packageCpe = m.matches() && m.group(3) != null ? m.group(1) + m.group(2) : cpe;
        return new ProductCpe(cpe, packageCpe, name, layerPrefix);
    }

    /**
     * @return {@code true} if this is a Red Hat CPE
     */
    public boolean isRedHat() {
        return cpe.startsWith(REDHAT_PREFIX);
    }
}
