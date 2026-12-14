/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.redhat;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.wildfly.cve.scanner.model.ScoringMethod;
import org.wildfly.cve.scanner.model.Severity;
import org.wildfly.cve.scanner.model.SeverityRating;
import org.wildfly.cve.scanner.model.SourceRef;
import org.wildfly.cve.scanner.util.Json;
import org.wildfly.cve.scanner.util.Versions;

/**
 * What the Red Hat CSAF VEX document of a CVE says about the Red Hat build of OpenJDK 21 and later.
 * <p>
 * The document of an OpenJDK CVE is 1.5 MB, because it also lists the OpenJDK packages of every RHEL stream. Only the
 * streams {@code cpe:/a:redhat:openjdk:<release>} are of interest, and of them the states, the fixed builds and the
 * advisories, so {@link #reduce(String, JsonNode)} keeps these, which is what is cached.
 *
 * @param cve the CVE identifier
 * @param metadata the description, ratings and dates of the vulnerability
 * @param streams what the document says, by release ({@code 21}, {@code 25}), the releases it does not list are
 *        absent
 */
public record OpenJdkVex(String cve, VexMetadata metadata, Map<Integer, Stream> streams) {

    /** The first release of the Red Hat build of OpenJDK that is scanned. */
    public static final int FIRST_RELEASE = 21;

    private static final Pattern STREAM_CPE = Pattern.compile("^cpe:/a:redhat:openjdk:(\\d+)$");
    // <package>-<epoch>:<version>-<release>, 21.0.13.1.2-1.0 for java-21-openjdk.portable.jdk.x86_64.tar.xz-0:21.0.13.1.2-1.0
    private static final Pattern FIXED_BUILD = Pattern.compile("-\\d+:(\\d+(?:\\.\\d+)+-\\d+(?:\\.\\d+)*)$");
    private static final Set<VexState> SETTLED = EnumSet.of(VexState.FIXED, VexState.NOT_AFFECTED);

    /**
     * The state of a release of the Red Hat build of OpenJDK.
     *
     * @param states the states of the packages of the release
     * @param fixedVersions the builds fixing the vulnerability, such as {@code 21.0.13.1.2-1.0}, oldest first
     * @param advisories the advisories fixing the vulnerability
     */
    public record Stream(Set<VexState> states, List<String> fixedVersions, SortedSet<String> advisories) {

        /**
         * @return {@code true} if Red Hat states nothing else than that the release is fixed or not affected
         */
        public boolean isSettled() {
            return SETTLED.containsAll(states);
        }
    }

    /**
     * Keeps from a VEX document what is used to scan the Red Hat build of OpenJDK.
     *
     * @param cve the CVE the document describes
     * @param document the CSAF document
     * @return the reduced document, read by {@link #fromReduced(JsonNode)}
     */
    public static ObjectNode reduce(final String cve, final JsonNode document) {
        final Map<String, String> productCpes = new HashMap<>();
        for (JsonNode branch : document.path("product_tree").path("branches")) {
            VexParser.collectProducts(branch, productCpes);
        }
        // The product id of every release, the platform variants (openjdk-21::windows) have another CPE
        final Map<Integer, String> products = new TreeMap<>();
        productCpes.forEach((id, cpe) -> {
            final Matcher matcher = STREAM_CPE.matcher(cpe);
            if (matcher.matches() && Integer.parseInt(matcher.group(1)) >= FIRST_RELEASE) {
                products.put(Integer.parseInt(matcher.group(1)), id);
            }
        });

        final ObjectNode reduced = JsonNodeFactory.instance.objectNode();
        reduced.put("cve", cve);
        final ObjectNode streams = reduced.putObject("streams");
        for (JsonNode vulnerability : document.path("vulnerabilities")) {
            final Map<String, VexParser.Remediation> remediations = VexParser.remediations(vulnerability);
            products.forEach((release, product) -> {
                final ObjectNode stream = stream(vulnerability.path("product_status"), product, remediations);
                if (stream != null) {
                    streams.set(Integer.toString(release), stream);
                }
            });
            metadata(reduced, VexParser.metadata(cve, document, vulnerability));
        }
        return reduced;
    }

    private static ObjectNode stream(final JsonNode status, final String product,
            final Map<String, VexParser.Remediation> remediations) {
        final Set<VexState> states = EnumSet.noneOf(VexState.class);
        final SortedSet<String> fixed = new TreeSet<>(Versions::compare);
        final SortedSet<String> advisories = new TreeSet<>();
        final String prefix = product + ":";
        status.fields().forEachRemaining(category -> {
            for (JsonNode productId : category.getValue()) {
                final String id = productId.asText();
                // openjdk-21:<package>, not the platform variants openjdk-21::windows:<package>
                if (!id.startsWith(prefix) || id.startsWith(prefix + ":")) {
                    continue;
                }
                final VexParser.Remediation remediation = remediations.get(id);
                states.add(VexParser.state(category.getKey(), remediation));
                if ("fixed".equals(category.getKey())) {
                    final Matcher build = FIXED_BUILD.matcher(id);
                    if (build.find()) {
                        fixed.add(build.group(1));
                    }
                    if (remediation != null && remediation.advisory() != null) {
                        advisories.add(remediation.advisory());
                    }
                }
            }
        });
        if (states.isEmpty()) {
            return null;
        }
        final ObjectNode stream = JsonNodeFactory.instance.objectNode();
        final ArrayNode stateNodes = stream.putArray("states");
        states.forEach(state -> stateNodes.add(state.name()));
        final ArrayNode fixedNodes = stream.putArray("fixed");
        fixed.forEach(fixedNodes::add);
        final ArrayNode advisoryNodes = stream.putArray("advisories");
        advisories.forEach(advisoryNodes::add);
        return stream;
    }

    private static void metadata(final ObjectNode reduced, final VexMetadata metadata) {
        reduced.put("summary", metadata.summary());
        reduced.put("description", metadata.description());
        reduced.put("released", metadata.releaseDate() == null ? "" : metadata.releaseDate().toString());
        final ArrayNode cwes = reduced.putArray("cwes");
        metadata.cwes().forEach(cwes::add);
        final ArrayNode ratings = reduced.putArray("ratings");
        for (SeverityRating rating : metadata.ratings()) {
            final ObjectNode node = ratings.addObject();
            if (rating.score() != null) {
                node.put("score", rating.score());
            }
            node.put("severity", rating.severity().name());
            node.put("method", rating.method().name());
            node.put("vector", rating.vector() == null ? "" : rating.vector());
        }
    }

    /**
     * @param reduced a document made by {@link #reduce(String, JsonNode)}
     * @return the document
     */
    public static OpenJdkVex fromReduced(final JsonNode reduced) {
        final String cve = Json.text(reduced, "cve");
        final SourceRef redHat = SourceRef.redHat(cve);
        final List<SeverityRating> ratings = new ArrayList<>();
        for (JsonNode rating : reduced.path("ratings")) {
            ratings.add(new SeverityRating(redHat, rating.hasNonNull("score") ? rating.get("score").asDouble() : null,
                    Severity.valueOf(Json.text(rating, "severity")), ScoringMethod.valueOf(Json.text(rating, "method")),
                    Json.text(rating, "vector").isEmpty() ? null : Json.text(rating, "vector")));
        }
        final List<Integer> cwes = new ArrayList<>();
        reduced.path("cwes").forEach(cwe -> cwes.add(cwe.asInt()));
        final VexMetadata metadata = new VexMetadata(Json.text(reduced, "summary"), Json.text(reduced, "description"),
                List.copyOf(ratings), List.copyOf(cwes), Json.instant(Json.text(reduced, "released")));

        final Map<Integer, Stream> streams = new LinkedHashMap<>();
        reduced.path("streams").fields().forEachRemaining(entry -> {
            final Set<VexState> states = EnumSet.noneOf(VexState.class);
            entry.getValue().path("states").forEach(state -> states.add(VexState.valueOf(state.asText())));
            final SortedSet<String> advisories = new TreeSet<>(Json.strings(entry.getValue(), "advisories"));
            streams.put(Integer.valueOf(entry.getKey()),
                    new Stream(states, List.copyOf(Json.strings(entry.getValue(), "fixed")), advisories));
        });
        return new OpenJdkVex(cve, metadata, Map.copyOf(streams));
    }
}
