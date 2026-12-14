/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.redhat;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

import com.fasterxml.jackson.databind.JsonNode;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.cache.CacheBucket;
import org.wildfly.cve.scanner.cache.CachedFetch;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.http.JsonHttpClient;
import org.wildfly.cve.scanner.util.Json;

/**
 * Client for the Red Hat security data: the package search of the legacy API and the CSAF 2.0 VEX document of a CVE.
 */
public final class RedHatSecurityClient {

    private static final String PACKAGE_SEARCH = "https://access.redhat.com/hydra/rest/securitydata/cve.json?package=";
    private static final String VEX_FEED = "https://security.access.redhat.com/data/csaf/v2/vex-feed/";

    private final JsonHttpClient http;
    private final ResponseCache cache;
    private final ScanLog log;
    private final Duration packageMaxAge;
    private final Duration documentMaxAge;

    /**
     * @param http the client reaching the Red Hat security data
     * @param cache the cache of the answers
     * @param log the log
     * @param packageMaxAge how long a package search is used before Red Hat is asked again
     * @param documentMaxAge how long a VEX document is used before it is downloaded again
     */
    public RedHatSecurityClient(final JsonHttpClient http, final ResponseCache cache, final ScanLog log,
            final Duration packageMaxAge, final Duration documentMaxAge) {
        this.http = http;
        this.cache = cache;
        this.log = log;
        this.packageMaxAge = packageMaxAge;
        this.documentMaxAge = documentMaxAge;
    }

    /**
     * Finds the CVEs known to Red Hat for a package.
     *
     * @param packageName the name of the package (the artifact id for Maven)
     * @return the CVE IDs
     * @throws org.wildfly.cve.scanner.LookupException if the request fails
     */
    public Set<String> findCves(final String packageName) {
        final Optional<JsonNode> cached = CachedFetch.get(cache, CacheBucket.REDHAT_PACKAGE, packageName, packageMaxAge,
                log, () -> http.get(URI.create(PACKAGE_SEARCH + URLEncoder.encode(packageName, StandardCharsets.UTF_8))));
        final Set<String> cves = new TreeSet<>();
        if (cached.isPresent()) {
            for (JsonNode item : cached.get()) {
                final String cve = Json.text(item, "CVE");
                if (!cve.isEmpty()) {
                    cves.add(cve);
                }
            }
        }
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
        return CachedFetch.get(cache, CacheBucket.CSAF_VEX, cve, documentMaxAge, log, () -> download(cve))
                .map(node -> VexParser.parse(cve, node));
    }

    /**
     * Fetches what the VEX document of a CVE says about the Red Hat build of OpenJDK. The document is cached reduced to
     * that, it is 1.5 MB.
     *
     * @param cve the CVE id, such as {@code CVE-2025-30698}
     * @return the reduced document, empty if Red Hat publishes none for this CVE
     * @throws org.wildfly.cve.scanner.LookupException if the request fails
     */
    public Optional<OpenJdkVex> fetchOpenJdkVex(final String cve) {
        return CachedFetch.get(cache, CacheBucket.OPENJDK_VEX, cve, documentMaxAge, log,
                () -> download(cve).map(node -> OpenJdkVex.reduce(cve, node))).map(OpenJdkVex::fromReduced);
    }

    private Optional<JsonNode> download(final String cve) {
        final String[] parts = cve.split("-");
        if (parts.length < 3) {
            return Optional.empty();
        }
        final URI uri = URI.create(VEX_FEED + parts[1] + "/" + cve.toLowerCase(Locale.ROOT) + ".json");
        return http.get(uri);
    }
}
