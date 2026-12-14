/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.jvm;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import com.fasterxml.jackson.databind.JsonNode;
import org.wildfly.cve.scanner.util.Json;

/**
 * The OpenJDK vulnerabilities published in the Temurin Vulnerability Disclosure Report (VDR) of Adoptium, a CycloneDX
 * document generated from the advisories of the OpenJDK Vulnerability Group.
 * <p>
 * The report states, for each vulnerability and each feature release it affects, the last version affected, and not
 * the first one: every older version of the release is affected as well.
 *
 * @param tag the tag of the GitHub release of the report, {@code temurin-vdr-08-12-2026-48056159636}
 * @param vulnerabilities the vulnerabilities that have a version range
 */
public record TemurinVdr(String tag, List<Vulnerability> vulnerabilities) {

    /**
     * A rating of a vulnerability.
     *
     * @param source the name of the source of the rating
     * @param url the page of the rating, may be empty
     * @param score the base score, {@code null} if there is none
     * @param vector the CVSS 3.1 vector without its prefix, empty if there is none
     */
    public record Rating(String source, String url, Double score, String vector) {
    }

    /**
     * A vulnerability of the report.
     *
     * @param id the CVE id
     * @param description the description
     * @param published the publication date, {@code YYYY-MM-DD} or empty
     * @param lastAffected the last affected version of each feature release it affects
     * @param ratings the ratings, the first one being the one of the OpenJDK advisory
     */
    public record Vulnerability(String id, String description, String published, Map<Integer, JvmVersion> lastAffected,
            List<Rating> ratings) {

        /**
         * @param jvm a JVM
         * @return {@code true} if the JVM is affected: its feature release is listed and its version is not above the
         *         last affected one
         */
        public boolean affects(final JvmVersion jvm) {
            final JvmVersion last = lastAffected.get(jvm.feature());
            return last != null && jvm.compareTo(last) <= 0;
        }
    }

    /**
     * @param feature a feature release, {@code 21}
     * @return {@code true} if a vulnerability of the report affects the release: for any other release the report has
     *         no data, which is not the same as no vulnerability
     */
    public boolean covers(final int feature) {
        return vulnerabilities.stream().anyMatch(v -> v.lastAffected().containsKey(feature));
    }

    /**
     * @param jvm a JVM
     * @return the vulnerabilities affecting it, in the order of the report
     */
    public List<Vulnerability> affecting(final JvmVersion jvm) {
        return vulnerabilities.stream().filter(v -> v.affects(jvm)).toList();
    }

    /**
     * Reads a report, in the form it is cached: the fields used, and the version range of each vulnerability as the
     * text of the report, {@code vers:generic/11.0.27|17.0.15|21.0.7|8u452}.
     *
     * @param reduced the cached document
     * @return the report
     */
    static TemurinVdr fromReduced(final JsonNode reduced) {
        final List<Vulnerability> vulnerabilities = new ArrayList<>();
        for (JsonNode node : reduced.path("vulnerabilities")) {
            final Map<Integer, JvmVersion> last = lastAffected(Json.text(node, "range"));
            if (last.isEmpty()) {
                continue;
            }
            final List<Rating> ratings = new ArrayList<>();
            for (JsonNode rating : node.path("ratings")) {
                ratings.add(new Rating(Json.text(rating, "source"), Json.text(rating, "url"),
                        rating.hasNonNull("score") ? rating.get("score").asDouble() : null,
                        Json.text(rating, "vector")));
            }
            vulnerabilities.add(new Vulnerability(Json.text(node, "id"), Json.text(node, "description"),
                    Json.text(node, "published"), last, ratings));
        }
        return new TemurinVdr(Json.text(reduced, "tag"), vulnerabilities);
    }

    /**
     * @param range a version range of the report, {@code vers:generic/11.0.27|17.0.15|21.0.7|8u452}
     * @return the highest version of each feature release it lists, a version that cannot be read being ignored
     */
    static Map<Integer, JvmVersion> lastAffected(final String range) {
        final Map<Integer, JvmVersion> last = new TreeMap<>();
        final int slash = range.indexOf('/');
        for (String text : range.substring(slash + 1).split("\\|")) {
            JvmVersion.parse(text).ifPresent(version -> last.merge(version.feature(), version,
                    (a, b) -> a.compareTo(b) >= 0 ? a : b));
        }
        return last;
    }
}
