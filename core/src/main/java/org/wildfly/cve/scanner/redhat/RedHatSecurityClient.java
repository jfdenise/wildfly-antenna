/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.redhat;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import org.wildfly.cve.scanner.cache.CacheBucket;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.http.JsonHttpClient;
import org.wildfly.cve.scanner.util.Json;

/**
 * Client for the Red Hat security data: the CVEs affecting a package, and the CSAF VEX document of a CVE.
 */
public final class RedHatSecurityClient {

    private static final String PACKAGE_SEARCH = "https://access.redhat.com/hydra/rest/securitydata/cve.json?package=";
    private static final String VEX_FEED = "https://security.access.redhat.com/data/csaf/v2/vex-feed/";

    private final JsonHttpClient http;
    private final ResponseCache cache;

    public RedHatSecurityClient(final JsonHttpClient http, final ResponseCache cache) {
        this.http = http;
        this.cache = cache;
    }

    /**
     * Searches the CVEs Red Hat tracks for a package.
     *
     * @param packageName the package name
     * @return the CVE ids, possibly empty
     * @throws org.wildfly.cve.scanner.LookupException if the request fails
     */
    public List<String> findCves(final String packageName) {
        final Optional<JsonNode> cached = cache.get(CacheBucket.REDHAT_PACKAGE, packageName);
        if (cached.isPresent()) {
            return strings(cached.get());
        }
        final URI uri = URI.create(PACKAGE_SEARCH + URLEncoder.encode(packageName, StandardCharsets.UTF_8));
        final List<String> cves = new ArrayList<>();
        http.get(uri).ifPresent(answer -> answer.forEach(item -> {
            final String cve = Json.text(item, "CVE");
            if (!cve.isEmpty()) {
                cves.add(cve);
            }
        }));
        final var array = JsonNodeFactory.instance.arrayNode();
        cves.forEach(array::add);
        cache.put(CacheBucket.REDHAT_PACKAGE, packageName, array);
        return cves;
    }

    /**
     * Fetches the VEX document of a CVE.
     *
     * @param cve the CVE id, such as {@code CVE-2024-29025}
     * @return the parsed document, empty if Red Hat publishes none for this CVE
     * @throws org.wildfly.cve.scanner.LookupException if the request fails
     */
    public Optional<VexDocument> fetchVex(final String cve) {
        final Optional<JsonNode> cached = cache.get(CacheBucket.CSAF_VEX, cve);
        final Optional<JsonNode> document = cached.isPresent() ? cached : download(cve);
        return document.map(node -> VexParser.parse(cve, node));
    }

    private Optional<JsonNode> download(final String cve) {
        final String[] parts = cve.split("-");
        if (parts.length < 3) {
            return Optional.empty();
        }
        final URI uri = URI.create(VEX_FEED + parts[1] + "/" + cve.toLowerCase(java.util.Locale.ROOT) + ".json");
        final Optional<JsonNode> document = http.get(uri);
        document.ifPresent(node -> cache.put(CacheBucket.CSAF_VEX, cve, node));
        return document;
    }

    private static List<String> strings(final JsonNode array) {
        final List<String> values = new ArrayList<>();
        array.forEach(v -> values.add(v.asText()));
        return values;
    }
}
