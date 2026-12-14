/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.tools.cpe;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Consumer;

import org.wildfly.cve.scanner.model.Ecosystem;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.nvd.CpeMappings;
import org.wildfly.cve.scanner.sbom.RedHatVersions;

/**
 * Checks a CPE mapping against the components of an SBOM and the NVD CPE dictionary.
 */
public final class MappingChecker {

    /**
     * What the dictionary says about a product of the mapping.
     *
     * @param product the {@code vendor:product}
     * @param artifacts the {@code groupId:artifactId} mapped to it, that are checked
     * @param entry the answer of the dictionary
     */
    public record ProductCheck(String product, List<String> artifacts, CpeDictionary.Entry entry) {
    }

    /**
     * The result of a check.
     *
     * @param products the answer of the dictionary for each product checked
     * @param mixedVersions for a product, the versions found in the SBOM and the artifacts at each. Only the products
     *        whose artifacts are not the same at each version, such as an artifact versioned on its own
     * @param newArtifacts the Maven artifacts of the SBOM that are in no section of the mapping, with their versions:
     *        nobody has decided about them
     * @param toCheck the Maven artifacts of the SBOM that are in the {@code toCheck} section, with their versions:
     *        they have candidate products nobody has confirmed
     * @param notMappedInSbom how many artifacts of the SBOM are in the {@code notMapped} section
     * @param mappedInSbom how many mapped artifacts the SBOM contains
     */
    public record Report(List<ProductCheck> products, Map<String, Map<String, Set<String>>> mixedVersions,
            Map<String, Set<String>> newArtifacts, Map<String, Set<String>> toCheck, int notMappedInSbom,
            int mappedInSbom) {

        /**
         * @return the products that are deprecated, with the replacement the dictionary names
         */
        public List<ProductCheck> replaceable() {
            return products.stream().filter(p -> p.entry().status() == CpeDictionary.Status.DEPRECATED
                    && !p.entry().replacement().isEmpty()).toList();
        }

        /**
         * @return the products that need a decision: no longer in the dictionary, deprecated without a replacement, or
         *         not checked
         */
        public List<ProductCheck> unresolved() {
            return products.stream().filter(p -> switch (p.entry().status()) {
                case CURRENT -> false;
                case DEPRECATED -> p.entry().replacement().isEmpty();
                case UNKNOWN, FAILED -> true;
            }).toList();
        }
    }

    private MappingChecker() {
    }

    /**
     * @param mappings the mapping
     * @param components the components of the SBOM
     * @param dictionary the NVD CPE dictionary
     * @param allEntries {@code true} to check every product of the mapping, {@code false} to check those of the
     *        artifacts found in the SBOM
     * @param progress receives a line before each product is looked up
     * @return the report
     */
    public static Report check(final CpeMappings mappings, final List<SbomComponent> components,
            final CpeDictionary dictionary, final boolean allEntries, final Consumer<String> progress) {
        final Map<String, String> entries = mappings.entries();
        final Set<String> inSbom = new TreeSet<>();
        final Map<String, Set<String>> newArtifacts = new TreeMap<>();
        final Map<String, Set<String>> toCheck = new TreeMap<>();
        final Set<String> notMapped = new TreeSet<>();
        final Map<String, Map<String, Set<String>>> versions = new TreeMap<>();
        for (SbomComponent component : components) {
            if (component.ecosystem() != Ecosystem.MAVEN || component.group().isEmpty()
                    || RedHatVersions.hasQualifier(component.version())) {
                continue;
            }
            final String key = component.displayName();
            if (!entries.containsKey(key)) {
                if (mappings.notMapped().containsKey(key)) {
                    notMapped.add(key);
                } else if (mappings.toCheck().containsKey(key)) {
                    toCheck.computeIfAbsent(key, k -> new TreeSet<>()).add(component.version());
                } else {
                    newArtifacts.computeIfAbsent(key, k -> new TreeSet<>()).add(component.version());
                }
                continue;
            }
            inSbom.add(key);
            mappings.resolve(component).ifPresent(cpe -> {
                final String[] parts = cpe.split("(?<!\\\\):");
                versions.computeIfAbsent(parts[3] + ":" + parts[4], k -> new TreeMap<>())
                        .computeIfAbsent(parts[5], k -> new TreeSet<>()).add(key);
            });
        }

        final Map<String, List<String>> byProduct = new TreeMap<>();
        for (Map.Entry<String, String> entry : entries.entrySet()) {
            if (allEntries || inSbom.contains(entry.getKey())) {
                byProduct.computeIfAbsent(vendorProduct(entry.getValue()), k -> new ArrayList<>()).add(entry.getKey());
            }
        }
        final List<ProductCheck> checks = new ArrayList<>();
        int index = 0;
        for (Map.Entry<String, List<String>> product : byProduct.entrySet()) {
            progress.accept("Checking " + product.getKey() + " (" + ++index + "/" + byProduct.size() + ")");
            checks.add(new ProductCheck(product.getKey(), product.getValue().stream().sorted().toList(),
                    dictionary.lookUp(product.getKey())));
        }
        // the same artifacts at two versions is not a drift, different artifacts of one product at different versions is
        versions.values().removeIf(byVersion -> byVersion.values().stream().distinct().count() < 2);
        return new Report(checks, versions, newArtifacts, toCheck, notMapped.size(), inSbom.size());
    }

    /**
     * @param value a mapping value, {@code vendor:product} or {@code vendor:product:targetSw}
     * @return the {@code vendor:product}
     */
    static String vendorProduct(final String value) {
        final String[] parts = value.split(":");
        return parts[0] + ":" + parts[1];
    }
}
