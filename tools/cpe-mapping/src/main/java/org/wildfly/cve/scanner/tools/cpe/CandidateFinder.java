/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.tools.cpe;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;

/**
 * Looks in the NVD CPE dictionary for the products an artifact may be. A name that looks alike is not proof that the
 * product is the artifact, or that the version of the artifact is the version of the product: the candidates are only
 * a place to start from.
 */
final class CandidateFinder {

    /** The most candidates kept for an artifact. */
    static final int LIMIT = 5;

    private static final Set<String> GENERIC = Set.of("org", "com", "io", "net", "de", "jboss", "wildfly", "jakarta",
            "eclipse", "apache", "github", "sun", "spec", "glassfish", "common", "api");

    private CandidateFinder() {
    }

    /**
     * @param artifact {@code groupId:artifactId}
     * @param dictionary the NVD CPE dictionary
     * @return the {@code vendor:product} whose name is, or contains, or is contained in, the name of the artifact, the
     *         ones named like the artifact first
     * @throws org.wildfly.cve.scanner.LookupException if the dictionary could not be queried
     */
    static List<String> find(final String artifact, final CpeDictionary dictionary) {
        final String groupId = artifact.substring(0, artifact.indexOf(':'));
        final String artifactId = artifact.substring(artifact.indexOf(':') + 1);
        final Set<String> keywords = new LinkedHashSet<>();
        keywords.add(words(artifactId));
        String groupWord = "";
        for (String segment : groupId.split("\\.")) {
            if (!GENERIC.contains(segment)) {
                groupWord = segment;
            }
        }
        if (!groupWord.isEmpty()) {
            keywords.add(words(groupWord));
        }
        final Set<String> found = new TreeSet<>();
        for (String keyword : keywords) {
            if (keyword.length() < 3) {
                continue;
            }
            for (String product : dictionary.search(keyword)) {
                if (related(product, artifactId, groupWord)) {
                    found.add(product);
                }
            }
        }
        final String name = normalize(artifactId);
        final List<String> sorted = new ArrayList<>(found);
        sorted.sort(Comparator.comparing((String product) -> !normalize(product.substring(product.indexOf(':') + 1))
                .equals(name)).thenComparing(Comparator.naturalOrder()));
        return sorted.size() > LIMIT ? List.copyOf(sorted.subList(0, LIMIT)) : List.copyOf(sorted);
    }

    private static boolean related(final String vendorProduct, final String artifactId, final String groupWord) {
        final String product = normalize(vendorProduct.substring(vendorProduct.indexOf(':') + 1));
        final String name = normalize(artifactId);
        if (product.length() < 4) {
            return false;
        }
        return product.equals(name) || name.contains(product) || product.contains(name)
                || (!groupWord.isEmpty() && product.equals(normalize(groupWord)));
    }

    /** The keyword search needs the words of a name separated by spaces. */
    private static String words(final String name) {
        return name.replaceAll("[-_.]+", " ").trim();
    }

    private static String normalize(final String name) {
        return name.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
    }
}
