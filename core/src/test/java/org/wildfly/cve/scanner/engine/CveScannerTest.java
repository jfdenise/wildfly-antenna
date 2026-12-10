/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.engine;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.http.JsonHttpClient;
import org.wildfly.cve.scanner.model.AnalysisState;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;
import org.wildfly.cve.scanner.sbom.CpeScope;

/**
 * Scans a small SBOM against canned answers of the services, no network involved.
 */
class CveScannerTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String RH_CPE = "cpe:/a:redhat:jboss_enterprise_application_platform:8";

    @TempDir
    Path dir;

    private FakeServices services;
    private Path sbom;

    @BeforeEach
    void setUp() throws IOException {
        services = new FakeServices();
        sbom = dir.resolve("sbom.cdx.json");
        try (InputStream in = getClass().getResourceAsStream("/mixed-sbom.cdx.json")) {
            Files.copy(in, sbom);
        }
        // OSV: the downstream library has a vulnerability Red Hat fixed, the upstream one a real one
        services.osv("Maven:org.jboss.example:downstream-lib@1.0.0", "GHSA-aaaa");
        services.osv("Maven:com.acme:upstream-lib@2.0.0", "GHSA-bbbb");
        services.osvVulnerability("GHSA-aaaa", "CVE-2024-1111", "fixed by Red Hat");
        services.osvVulnerability("GHSA-bbbb", "CVE-2024-3333", "upstream problem");
        services.vex("CVE-2024-1111", vex("CVE-2024-1111", "fixed", "eap-8.1.z"));
        // Red Hat tracks another CVE on the downstream library
        services.packageCves("downstream-lib", "CVE-2024-2222");
        services.vex("CVE-2024-2222", vex("CVE-2024-2222", "known_affected", "eap-8.1.z"));
    }

    private ScanResult scan(final ScanOptions options) {
        return new CveScanner(options, services, ResponseCache.disabled()).scan(
                org.wildfly.cve.scanner.sbom.SbomReader.read(sbom));
    }

    private VulnerabilityRecord find(final ScanResult result, final String id) {
        return result.vulnerabilities().stream().filter(v -> id.equals(v.id())).findFirst().orElse(null);
    }

    @Test
    void mixesUpstreamAndRedHatComponents() {
        final ScanResult result = scan(ScanOptions.builder().build());

        assertThat(result.totalComponents()).isEqualTo(3);
        assertThat(result.downstreamComponents()).isEqualTo(1);
        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id)
                .containsExactlyInAnyOrder("CVE-2024-2222", "CVE-2024-3333");

        // Red Hat fixed CVE-2024-1111: the OSV finding on the downstream component is dropped
        assertThat(find(result, "CVE-2024-1111")).isNull();

        final VulnerabilityRecord redHat = find(result, "CVE-2024-2222");
        assertThat(redHat.source().name()).isEqualTo("RED HAT");
        assertThat(redHat.analysis().state()).isEqualTo(AnalysisState.IN_TRIAGE);
        assertThat(redHat.affected()).extracting(a -> a.bomRef()).hasSize(1);

        // The upstream component is only known to OSV
        final VulnerabilityRecord upstream = find(result, "CVE-2024-3333");
        assertThat(upstream.source().name()).isEqualTo("NVD");
        assertThat(upstream.analysis()).isNull();
        assertThat(upstream.affected()).extracting(a -> a.version()).containsExactly("2.0.0");
        assertThat(services.requested).noneMatch(u -> u.contains("cve-2024-3333"))
                .noneMatch(u -> u.endsWith("package=upstream-lib"));
    }

    @Test
    void allScopeChecksUpstreamComponentsWithRedHatData() {
        final ScanResult result = scan(ScanOptions.builder().cpeScope(CpeScope.ALL).build());
        assertThat(result.downstreamComponents()).isEqualTo(3);
        assertThat(services.requested).anyMatch(u -> u.endsWith("package=upstream-lib"))
                .anyMatch(u -> u.endsWith("package=nested"));
    }

    @Test
    void sbomWithoutCpeIsOnlyScannedAgainstOsv() throws IOException {
        final String withoutCpe = Files.readString(sbom).replaceAll("(?s)\"metadata\": \\{.*?\\},\\s*\"components\"",
                "\"components\"");
        Files.writeString(sbom, withoutCpe);
        for (CpeScope scope : CpeScope.values()) {
            services.requested.clear();
            final ScanResult result = scan(ScanOptions.builder().cpeScope(scope).build());
            assertThat(result.downstreamComponents()).isZero();
            assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id)
                    .containsExactlyInAnyOrder("CVE-2024-1111", "CVE-2024-3333");
            assertThat(services.requested).noneMatch(u -> u.contains("access.redhat.com"));
        }
    }

    @Test
    void cpeOverrideReplacesTheDeclaredOne() {
        final ScanResult result = scan(
                ScanOptions.builder().cpeOverride("cpe:/a:redhat:other:9.0").build());
        // The VEX documents only know the EAP product
        assertThat(find(result, "CVE-2024-2222")).isNull();
    }

    @Test
    void failedLookupsAreSkipped() {
        services.failing.add("CVE-2024-2222");
        final ScanResult result = scan(ScanOptions.builder().build());
        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id).containsExactly("CVE-2024-3333");
    }

    @Test
    void writesEnrichedSbom() throws IOException {
        final Path output = dir.resolve("out.json");
        final ScanResult result = new CveScanner(ScanOptions.builder().build(), services, ResponseCache.disabled())
                .scan(dir, output);
        assertThat(result.vulnerabilities()).hasSize(2);

        final JsonNode written = MAPPER.readTree(output.toFile());
        assertThat(written.path("vulnerabilities")).hasSize(2);
        final JsonNode redHat = written.path("vulnerabilities").get(0).path("id").asText().equals("CVE-2024-2222")
                ? written.path("vulnerabilities").get(0)
                : written.path("vulnerabilities").get(1);
        assertThat(redHat.path("analysis").path("state").asText()).isEqualTo("in_triage");
        assertThat(redHat.path("affects").get(0).path("ref").asText()).startsWith("pkg:maven/org.jboss.example/");
        assertThat(redHat.path("ratings").get(0).path("source").path("name").asText()).isEqualTo("RED HAT");
        assertThat(written.path("metadata").path("tools").path("components").toString()).contains("wildfly-cve-scanner");
    }

    private static JsonNode vex(final String cve, final String category, final String product) {
        final ObjectNode root = JsonNodeFactory.instance.objectNode();
        final ObjectNode productNode = JsonNodeFactory.instance.objectNode();
        productNode.put("product_id", product);
        productNode.putObject("product_identification_helper").put("cpe", RH_CPE + ".1");
        final ObjectNode branch = root.putObject("product_tree").putArray("branches").addObject();
        branch.set("product", productNode);

        final ObjectNode vulnerability = root.putArray("vulnerabilities").addObject();
        vulnerability.put("cve", cve);
        vulnerability.putArray("notes").addObject().put("category", "description").put("text", "Description of " + cve);
        final ObjectNode cvss = vulnerability.putArray("scores").addObject().putObject("cvss_v3");
        cvss.put("baseScore", 7.5).put("baseSeverity", "HIGH").put("version", "3.1")
                .put("vectorString", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H");
        vulnerability.putArray("cwe").addObject().put("id", "CWE-835");
        vulnerability.putObject("product_status").putArray(category).add(product + ":downstream-lib");
        return root;
    }

    /** Canned answers of OSV.dev and Red Hat. */
    private static final class FakeServices implements JsonHttpClient {
        final Map<String, List<String>> osvIds = new HashMap<>();
        final Map<String, JsonNode> documents = new HashMap<>();
        final List<String> failing = new ArrayList<>();
        final List<String> requested = new ArrayList<>();

        void osv(final String key, final String id) {
            osvIds.computeIfAbsent(key, k -> new ArrayList<>()).add(id);
        }

        void osvVulnerability(final String id, final String cve, final String summary) {
            final ObjectNode node = JsonNodeFactory.instance.objectNode();
            node.put("id", id);
            node.putArray("aliases").add(cve);
            node.put("summary", summary);
            node.put("published", "2024-01-02T03:04:05Z");
            node.putArray("severity").addObject().put("type", "CVSS_V3")
                    .put("score", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H");
            node.putObject("database_specific").put("severity", "HIGH").putArray("cwe_ids").add("CWE-79");
            documents.put("https://api.osv.dev/v1/vulns/" + id, node);
        }

        void vex(final String cve, final JsonNode document) {
            final String year = cve.split("-")[1];
            documents.put("https://security.access.redhat.com/data/csaf/v2/vex-feed/" + year + "/" + cve.toLowerCase()
                    + ".json", document);
        }

        void packageCves(final String packageName, final String... cves) {
            final ArrayNode array = JsonNodeFactory.instance.arrayNode();
            for (String cve : cves) {
                array.addObject().put("CVE", cve);
            }
            documents.put("https://access.redhat.com/hydra/rest/securitydata/cve.json?package=" + packageName, array);
        }

        @Override
        public synchronized Optional<JsonNode> get(final URI uri) {
            final String url = uri.toString();
            requested.add(url);
            if (failing.stream().anyMatch(f -> url.toLowerCase().contains(f.toLowerCase()))) {
                throw new org.wildfly.cve.scanner.LookupException("HTTP 500 from " + url);
            }
            return Optional.ofNullable(documents.get(url));
        }

        @Override
        public synchronized JsonNode post(final URI uri, final JsonNode body) {
            final ArrayNode results = JsonNodeFactory.instance.arrayNode();
            for (JsonNode query : body.path("queries")) {
                final String name = query.path("package").path("name").asText();
                final String key = "Maven:" + name + "@" + query.path("version").asText();
                final ObjectNode result = results.addObject();
                final ArrayNode vulns = result.putArray("vulns");
                osvIds.getOrDefault(key, List.of()).forEach(id -> vulns.addObject().put("id", id));
                if (vulns.isEmpty()) {
                    result.remove("vulns");
                }
            }
            return JsonNodeFactory.instance.objectNode().set("results", results);
        }
    }
}
