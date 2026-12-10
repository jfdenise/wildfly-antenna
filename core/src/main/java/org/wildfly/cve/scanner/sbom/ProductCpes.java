/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.sbom;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

import org.wildfly.cve.scanner.model.ProductCpe;
import org.wildfly.cve.scanner.model.SbomComponent;

/**
 * The CPEs of the product an SBOM describes, and the rule deciding which components they apply to.
 * <p>
 * A component is <em>downstream</em> when it is a Red Hat build: it has its own Red Hat CPE, or a
 * {@code .redhat-NNNNN} qualifier in its version or purl. Downstream components are checked against Red Hat security
 * data using the Red Hat CPE of the product. The others are <em>upstream</em> components, only checked against
 * OSV.dev. When no Red Hat CPE is available, every component is upstream and Red Hat security data is not queried.
 */
public final class ProductCpes {

    private final List<ProductCpe> cpes;
    private final CpeScope scope;

    /**
     * @param cpes the CPEs of the product, the first without layer being the default
     * @param scope which components use the product CPEs
     */
    public ProductCpes(final List<ProductCpe> cpes, final CpeScope scope) {
        this.cpes = List.copyOf(cpes);
        this.scope = scope;
    }

    /**
     * Product CPEs declared by an SBOM: the CPE of the root component, and the CPE of every top level framework
     * component, which applies to the components located under the layer of the same name.
     *
     * @param rootCpe the CPE of the root component, may be {@code null}
     * @param rootName the name of the root component
     * @param frameworks the top level framework components
     * @return the CPEs
     */
    static List<ProductCpe> declared(final String rootCpe, final String rootName, final List<SbomComponent> frameworks) {
        final List<ProductCpe> cpes = new ArrayList<>();
        if (rootCpe != null && !rootCpe.isEmpty()) {
            cpes.add(ProductCpe.of(rootCpe, rootName == null || rootName.isEmpty() ? "JBoss EAP Base" : rootName, null));
        }
        for (SbomComponent framework : frameworks) {
            final String lower = framework.name().toLowerCase(Locale.ROOT);
            final String layer = lower.contains("xp") || lower.contains("microprofile") ? "microprofile" : null;
            cpes.add(ProductCpe.of(framework.cpe(), framework.name().isEmpty() ? "Framework" : framework.name(), layer));
        }
        return cpes;
    }

    /**
     * @param cpe a CPE to use for the whole product, replacing the declared ones
     * @param scope which components use the product CPE
     * @return the CPEs
     */
    public static ProductCpes overridden(final String cpe, final CpeScope scope) {
        return new ProductCpes(List.of(ProductCpe.of(cpe, "Target Product Override", null)), scope);
    }

    /**
     * @return the CPEs of the product
     */
    public List<ProductCpe> all() {
        return cpes;
    }

    /**
     * @param other the scope to apply
     * @return the same CPEs with another scope
     */
    public ProductCpes withScope(final CpeScope other) {
        return new ProductCpes(cpes, other);
    }

    /**
     * Resolves the CPE a component is checked with against Red Hat security data.
     *
     * @param component the component
     * @return the Red Hat CPE, empty if the component is upstream and only checked against OSV.dev
     */
    public Optional<ProductCpe> resolve(final SbomComponent component) {
        if (component.cpe().startsWith(ProductCpe.REDHAT_PREFIX)) {
            return Optional.of(ProductCpe.of(component.cpe(), component.name().isEmpty() ? "Component CPE" : component.name(), null));
        }
        if (scope != CpeScope.ALL && !isRedHatBuilt(component)) {
            return Optional.empty();
        }
        return productFor(component);
    }

    private static boolean isRedHatBuilt(final SbomComponent component) {
        return RedHatVersions.hasQualifier(component.version()) || RedHatVersions.hasQualifier(component.purl());
    }

    private Optional<ProductCpe> productFor(final SbomComponent component) {
        // Red Hat security data is only about Red Hat products
        final List<ProductCpe> redHatCpes = cpes.stream().filter(ProductCpe::isRedHat).toList();
        for (ProductCpe cpe : redHatCpes) {
            if (cpe.layerPrefix() != null && component.location().contains(cpe.layerPrefix())) {
                return Optional.of(cpe);
            }
        }
        for (ProductCpe cpe : redHatCpes) {
            if (cpe.layerPrefix() == null) {
                return Optional.of(cpe);
            }
        }
        return redHatCpes.stream().findFirst();
    }
}
