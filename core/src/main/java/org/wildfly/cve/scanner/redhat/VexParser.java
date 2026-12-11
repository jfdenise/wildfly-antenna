/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.redhat;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import org.wildfly.cve.scanner.model.ScoringMethod;
import org.wildfly.cve.scanner.model.Severity;
import org.wildfly.cve.scanner.model.SeverityRating;
import org.wildfly.cve.scanner.model.SourceRef;
import org.wildfly.cve.scanner.util.Json;

/**
 * Reads the Red Hat CSAF 2.0 VEX document of a CVE.
 * <p>
 * Product ids have the form {@code <product>[:<package>]}. The product is resolved to a CPE through the product tree and
 * the package part is reduced to package names (without architecture, version and {@code .src} suffix).
 */
public final class VexParser {

    private static final Pattern ADVISORY = Pattern.compile("(RH[SBE]A-\\d{4}:\\d+)");
    private static final Pattern VERSION_SUFFIX = Pattern.compile("-\\d+:.*$");
    private static final Pattern ZERO_EPOCH_SUFFIX = Pattern.compile("-0:.*$");
    // <product>:<artifact>-<epoch>:<version>, as opposed to the RPM ids <product>::<os>:<package>-<epoch>:<version>
    private static final Pattern FIXED_ARTIFACT = Pattern.compile("^[^:]+:[^:]+-\\d+:(.+)$");
    private static final Pattern RELEASE_SUFFIX = Pattern.compile("-\\d+$");
    private static final List<String> TARGETING_STATUSES = List.of("known_affected", "known_not_affected",
            "under_investigation");

    private VexParser() {
    }

    /**
     * @param cve the CVE the document describes
     * @param document the CSAF document
     * @return the parsed document
     */
    public static VexDocument parse(final String cve, final JsonNode document) {
        final Map<String, String> productCpes = new HashMap<>();
        for (JsonNode branch : document.path("product_tree").path("branches")) {
            collectProducts(branch, productCpes);
        }
        final List<VexEntry> entries = new ArrayList<>();
        final Set<String> targeted = new LinkedHashSet<>();
        VexMetadata metadata = VexMetadata.empty();
        for (JsonNode vulnerability : document.path("vulnerabilities")) {
            final Map<String, Remediation> remediations = remediations(vulnerability);
            final JsonNode status = vulnerability.path("product_status");
            collectTargetedPackages(status, targeted);
            status.fields().forEachRemaining(category -> {
                for (JsonNode productId : category.getValue()) {
                    entries.add(entry(category.getKey(), productId.asText(), productCpes, remediations));
                }
            });
            metadata = metadata(cve, document, vulnerability);
        }
        return new VexDocument(cve, List.copyOf(entries), Set.copyOf(targeted), metadata);
    }

    private static void collectProducts(final JsonNode branch, final Map<String, String> productCpes) {
        final JsonNode product = branch.path("product");
        final String id = Json.text(product, "product_id");
        final String cpe = Json.text(product.path("product_identification_helper"), "cpe");
        if (!id.isEmpty() && !cpe.isEmpty()) {
            productCpes.put(id, cpe);
        }
        for (JsonNode child : branch.path("branches")) {
            collectProducts(child, productCpes);
        }
    }

    private record Remediation(String category, String details, String advisory) {
    }

    private static Map<String, Remediation> remediations(final JsonNode vulnerability) {
        final Map<String, Remediation> remediations = new HashMap<>();
        for (JsonNode remediation : vulnerability.path("remediations")) {
            final String url = Json.text(remediation, "url");
            final String details = Json.text(remediation, "details");
            final Matcher advisory = ADVISORY.matcher(!url.isEmpty() ? url : details);
            final Remediation value = new Remediation(Json.text(remediation, "category"), details,
                    advisory.find() ? advisory.group(1) : null);
            for (JsonNode productId : remediation.path("product_ids")) {
                remediations.put(productId.asText(), value);
            }
        }
        return remediations;
    }

    private static void collectTargetedPackages(final JsonNode status, final Set<String> targeted) {
        for (String category : TARGETING_STATUSES) {
            for (JsonNode productId : status.path(category)) {
                final String id = productId.asText();
                final int colon = id.indexOf(':');
                if (colon >= 0 && !id.startsWith(":") && !id.startsWith(":", colon + 1)) {
                    targeted.add(withoutVersion(id.substring(colon + 1)));
                }
            }
        }
        for (JsonNode productId : status.path("fixed")) {
            final String[] parts = productId.asText().split(":", -1);
            if (parts.length == 2 && !parts[0].isEmpty()) {
                targeted.add(withoutVersion(parts[1]));
            }
        }
    }

    private static String withoutVersion(final String packagePart) {
        final String noVersion = VERSION_SUFFIX.matcher(packagePart).replaceAll("");
        return ZERO_EPOCH_SUFFIX.matcher(noVersion).replaceAll("").toLowerCase(Locale.ROOT);
    }

    private static VexEntry entry(final String category, final String productId, final Map<String, String> productCpes,
            final Map<String, Remediation> remediations) {
        final int colon = productId.indexOf(':');
        final String product = colon < 0 ? productId : productId.substring(0, colon);
        final String packageRaw = colon < 0 ? "" : productId.substring(colon + 1);
        final Remediation remediation = remediations.get(productId);
        return new VexEntry(productId, productCpes.getOrDefault(product, ""), packageNames(packageRaw),
                state(category, remediation), remediation == null ? null : remediation.advisory(),
                fixedVersion(category, productId));
    }

    private static String fixedVersion(final String category, final String productId) {
        if (!"fixed".equals(category)) {
            return null;
        }
        final Matcher matcher = FIXED_ARTIFACT.matcher(productId);
        return matcher.matches() ? matcher.group(1) : null;
    }

    private static Set<String> packageNames(final String packageRaw) {
        final Set<String> names = new LinkedHashSet<>();
        if (packageRaw.isEmpty()) {
            return names;
        }
        for (String part : packageRaw.split("/", -1)) {
            String name = part.split(":", -1)[0].strip();
            if (name.endsWith(".src")) {
                name = name.substring(0, name.length() - ".src".length());
            }
            name = RELEASE_SUFFIX.matcher(name).replaceFirst("");
            if (!name.isEmpty()) {
                names.add(name.toLowerCase(Locale.ROOT));
            }
            if (name.startsWith("eap8-") || name.startsWith("eap7-")) {
                names.add(name.substring(5).toLowerCase(Locale.ROOT));
            }
        }
        return names;
    }

    private static VexState state(final String category, final Remediation remediation) {
        switch (category) {
            case "fixed":
                return VexState.FIXED;
            case "under_investigation":
                return VexState.UNDER_INVESTIGATION;
            case "known_not_affected":
                return VexState.NOT_AFFECTED;
            case "known_affected":
                final String details = remediation == null ? "" : remediation.details().toLowerCase(Locale.ROOT);
                if (remediation != null && "no_fix_planned".equals(remediation.category())
                        || details.contains("will not fix")) {
                    return VexState.WILL_NOT_FIX;
                }
                if (details.contains("out of support scope")) {
                    return VexState.OUT_OF_SUPPORT_SCOPE;
                }
                if (details.contains("fix deferred")) {
                    return VexState.FIX_DEFERRED;
                }
                return VexState.AFFECTED;
            default:
                return VexState.OTHER;
        }
    }

    private static VexMetadata metadata(final String cve, final JsonNode document, final JsonNode vulnerability) {
        final String title = Json.text(vulnerability, "title");
        String summary = "";
        String description = "";
        for (JsonNode note : vulnerability.path("notes")) {
            final String category = Json.text(note, "category");
            if ("summary".equals(category)) {
                summary = Json.text(note, "text");
            } else if ("description".equals(category) || "general".equals(category)) {
                description = Json.text(note, "text");
            }
        }
        final String shortText = first(summary, title);
        final String longText = first(description, summary, title);

        final SourceRef redHat = SourceRef.redHat(cve);
        final List<SeverityRating> ratings = new ArrayList<>();
        for (JsonNode score : vulnerability.path("scores")) {
            final JsonNode cvss = score.path("cvss_v3");
            if (cvss.isObject() && !cvss.isEmpty()) {
                final String version = cvss.hasNonNull("version") ? cvss.path("version").asText() : "3.1";
                ratings.add(new SeverityRating(redHat, cvss.hasNonNull("baseScore") ? cvss.path("baseScore").asDouble() : null,
                        Severity.fromLabel(Json.text(cvss, "baseSeverity")),
                        "3.1".equals(version) ? ScoringMethod.CVSS_V31 : ScoringMethod.CVSS_V3,
                        Json.text(cvss, "vectorString")));
            }
        }

        final List<Integer> cwes = new ArrayList<>();
        final JsonNode cwe = vulnerability.path("cwe");
        if (cwe.isArray()) {
            cwe.forEach(c -> addCwe(cwes, c));
        } else {
            addCwe(cwes, cwe);
        }

        final String released = first(Json.text(vulnerability, "release_date"),
                Json.text(document.path("document").path("tracking"), "initial_release_date"));
        final Instant releaseDate = Json.instant(released);
        return new VexMetadata(shortText, longText, List.copyOf(ratings), List.copyOf(cwes), releaseDate);
    }

    private static void addCwe(final List<Integer> cwes, final JsonNode cwe) {
        final Integer number = Json.cweNumber(cwe.isObject() ? Json.text(cwe, "id") : cwe.asText(""));
        if (number != null && !cwes.contains(number)) {
            cwes.add(number);
        }
    }

    private static String first(final String... values) {
        for (String value : values) {
            if (value != null && !value.isEmpty()) {
                return value;
            }
        }
        return "";
    }
}
