/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.tools.cpe;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

import com.fasterxml.jackson.databind.JsonNode;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.http.JsonHttpClient;

/**
 * The NVD CPE dictionary API ({@code /rest/json/cpes/2.0}), queried with a {@code cpeMatchString} on the product. The
 * requests are spaced as NVD requires: 6.5 s without an API key, 0.7 s with one.
 */
public final class NvdCpeDictionary implements CpeDictionary {

    private static final String URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0?resultsPerPage=2000&cpeMatchString=";
    private static final String SEARCH_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0?resultsPerPage=300&keywordSearch=";
    private static final String API_KEY_HEADER = "apiKey";
    private static final long INTERVAL_MILLIS = 6_500;
    private static final long INTERVAL_WITH_KEY_MILLIS = 700;

    private final JsonHttpClient http;
    private final String apiKey;
    private final long intervalMillis;
    private long lastRequest;

    /**
     * @param http the HTTP client
     * @param apiKey the NVD API key, {@code null} or empty to use the public rate limit
     */
    public NvdCpeDictionary(final JsonHttpClient http, final String apiKey) {
        this(http, apiKey, apiKey == null || apiKey.isBlank() ? INTERVAL_MILLIS : INTERVAL_WITH_KEY_MILLIS);
    }

    NvdCpeDictionary(final JsonHttpClient http, final String apiKey, final long intervalMillis) {
        this.http = http;
        this.apiKey = apiKey == null || apiKey.isBlank() ? null : apiKey.trim();
        this.intervalMillis = intervalMillis;
    }

    /**
     * @return the minimum delay between two requests, in milliseconds
     */
    public long intervalMillis() {
        return intervalMillis;
    }

    @Override
    public Entry lookUp(final String vendorProduct) {
        try {
            return parse(request(vendorProduct));
        } catch (LookupException e) {
            return new Entry(Status.FAILED, "", e.getMessage());
        }
    }

    @Override
    public List<String> search(final String keywords) {
        final String query = URLEncoder.encode(keywords, StandardCharsets.UTF_8).replace("+", "%20");
        return parseSearch(request(URI.create(SEARCH_URL + query)));
    }

    private JsonNode request(final String vendorProduct) {
        final String cpe = "cpe:2.3:a:" + vendorProduct + ":*:*:*:*:*:*:*:*";
        return request(URI.create(URL + URLEncoder.encode(cpe, StandardCharsets.UTF_8).replace("%3A", ":")
                .replace("%2A", "*")));
    }

    private JsonNode request(final URI uri) {
        final long wait = lastRequest + intervalMillis - System.currentTimeMillis();
        if (wait > 0) {
            try {
                Thread.sleep(wait);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new LookupException("Interrupted while waiting to query NVD", e);
            }
        }
        lastRequest = System.currentTimeMillis();
        final Map<String, String> headers = apiKey == null ? Map.of() : Map.of(API_KEY_HEADER, apiKey);
        return http.get(uri, headers).orElseThrow(() -> new LookupException("NVD answered 404"));
    }

    static List<String> parseSearch(final JsonNode answer) {
        final Set<String> products = new TreeSet<>();
        for (JsonNode product : answer.path("products")) {
            final JsonNode cpe = product.path("cpe");
            if (!cpe.path("deprecated").asBoolean(false)) {
                vendorProduct(cpe.path("cpeName").asText("")).ifPresent(products::add);
            }
        }
        return List.copyOf(products);
    }

    static Entry parse(final JsonNode answer) {
        final JsonNode products = answer.path("products");
        if (!products.isArray() || products.isEmpty()) {
            return Entry.of(Status.UNKNOWN);
        }
        final Map<String, Integer> replacements = new HashMap<>();
        for (JsonNode product : products) {
            final JsonNode cpe = product.path("cpe");
            if (!cpe.path("deprecated").asBoolean(false)) {
                return Entry.of(Status.CURRENT);
            }
            for (JsonNode by : cpe.path("deprecatedBy")) {
                vendorProduct(by.path("cpeName").asText("")).ifPresent(vp -> replacements.merge(vp, 1, Integer::sum));
            }
        }
        final String replacement = replacements.entrySet().stream().max(Map.Entry.comparingByValue())
                .map(Map.Entry::getKey).orElse("");
        return new Entry(Status.DEPRECATED, replacement, "");
    }

    /**
     * @param cpeName a CPE 2.3 name
     * @return its {@code vendor:product}
     */
    static Optional<String> vendorProduct(final String cpeName) {
        final String[] parts = cpeName.split("(?<!\\\\):");
        return parts.length > 4 && parts[0].equals("cpe") ? Optional.of(parts[3] + ":" + parts[4]) : Optional.empty();
    }
}
