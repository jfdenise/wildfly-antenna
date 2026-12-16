/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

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
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.http.JsonHttpClient;
import org.wildfly.cve.scanner.model.AnalysisState;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;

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
    private final List<String> warnings = new ArrayList<>();

    /** A log keeping the warnings in {@link #warnings}. */
    private ScanLog recording() {
        return new ScanLog() {
            @Override
            public void info(final String message) {
            }

            @Override
            public void warn(final String message) {
                warnings.add(message);
            }

            @Override
            public void debug(final String message) {
            }
        };
    }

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
        // Red Hat tracks another CVE on the downstream library via package search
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
    void resultListsTheDeploymentsOfTheSbom() throws IOException {
        assertThat(scan(ScanOptions.builder().build()).deployments()).isEmpty();
        try (InputStream in = getClass().getResourceAsStream("/bootable-sbom.cdx.json")) {
            Files.copy(in, sbom, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        assertThat(scan(ScanOptions.builder().build()).deployments()).containsExactly("org.acme:shop");
    }

    @Test
    void sbomWithoutCpeIsOnlyScannedAgainstOsv() throws IOException {
        final String withoutCpe = Files.readString(sbom).replaceAll("(?s)\"metadata\": \\{.*?\\},\\s*\"components\"",
                "\"components\"");
        Files.writeString(sbom, withoutCpe);
        final ScanResult result = scan(ScanOptions.builder().build());
        assertThat(result.downstreamComponents()).isZero();
        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id)
                .containsExactlyInAnyOrder("CVE-2024-1111", "CVE-2024-3333");
        assertThat(services.requested).noneMatch(u -> u.contains("access.redhat.com"));
    }

    @Test
    void cpeOverrideReplacesTheDeclaredOne() {
        final ScanResult result = scan(
                ScanOptions.builder().cpeOverride("cpe:/a:redhat:other:9.0").build());
        // The VEX documents only know the EAP product
        assertThat(find(result, "CVE-2024-2222")).isNull();
    }

    @Test
    void suppressionsApplyToWildFlySbom() throws IOException {
        Files.writeString(sbom, Files.readString(sbom).replaceAll("(?s)\"metadata\": \\{.*?\\},\\s*\"components\"",
                "\"components\""));
        final ScanResult result = scan(ScanOptions.builder().suppressions(suppressions("CVE-2024-3333")).build());

        // The suppressed CVE of the upstream library is dropped, the other one is kept
        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id).containsExactly("CVE-2024-1111");
    }

    @Test
    void suppressionsNeverApplyToEapSbom() throws IOException {
        final ScanResult result = scan(ScanOptions.builder().suppressions(suppressions("CVE-2024-3333")).build());

        assertThat(result.downstreamComponents()).isEqualTo(1);
        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id)
                .containsExactlyInAnyOrder("CVE-2024-2222", "CVE-2024-3333");
    }

    @Test
    void suppressionsNeverApplyToTheComponentsOfAnApplication() throws IOException {
        // The same library, with the same vulnerability, in the server and in a deployment: only the server's is triaged
        Files.writeString(sbom, """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "bom-ref": "server-lib",
                      "group": "com.acme",
                      "name": "upstream-lib",
                      "version": "2.0.0",
                      "purl": "pkg:maven/com.acme/upstream-lib@2.0.0?type=jar"
                    },
                    {
                      "type": "framework",
                      "bom-ref": "wildfly",
                      "name": "WildFly",
                      "version": "41.0.1.Final"
                    },
                    {
                      "type": "application",
                      "bom-ref": "app",
                      "group": "org.acme",
                      "name": "shop",
                      "version": "1.0",
                      "components": [
                        {
                          "type": "library",
                          "bom-ref": "app-lib",
                          "group": "com.acme",
                          "name": "upstream-lib",
                          "version": "2.0.0",
                          "purl": "pkg:maven/com.acme/upstream-lib@2.0.0?type=jar"
                        }
                      ]
                    }
                  ],
                  "dependencies": [
                    { "ref": "wildfly", "provides": [ "server-lib" ] }
                  ]
                }
                """);
        final ScanResult result = scan(ScanOptions.builder().suppressions(suppressions("CVE-2024-3333")).build());

        final VulnerabilityRecord upstream = find(result, "CVE-2024-3333");
        assertThat(upstream).isNotNull();
        assertThat(upstream.affected()).extracting(a -> a.bomRef()).containsExactly("app-lib");
    }

    @Test
    void aCuratedSecurityManagerVulnerabilityIsKeptButNotApplicableOnEe11() throws IOException {
        services.osvVulnerability("GHSA-bbbb", "CVE-2026-147584", "jboss-vfs path permission under a SecurityManager");
        addServletApi("6.1.0");

        final VulnerabilityRecord ee11 = find(scan(ScanOptions.builder().build()), "CVE-2026-147584");

        assertThat(ee11).isNotNull();
        assertThat(ee11.analysis().state()).isEqualTo(AnalysisState.NOT_AFFECTED);
        assertThat(ee11.notApplicable()).contains("Jakarta EE 11", "security-manager");
    }

    @Test
    void aCuratedSecurityManagerVulnerabilityIsNotMarkedOnEe10() throws IOException {
        services.osvVulnerability("GHSA-bbbb", "CVE-2026-147584", "jboss-vfs path permission under a SecurityManager");
        addServletApi("6.0.0");

        final VulnerabilityRecord ee10 = find(scan(ScanOptions.builder().build()), "CVE-2026-147584");

        assertThat(ee10.analysis()).isNull();
        assertThat(ee10.notApplicable()).isNull();
    }

    private void addServletApi(final String version) throws IOException {
        Files.writeString(sbom, Files.readString(sbom).replace("\"components\": [", "\"components\": [\n    {\n"
                + "      \"type\": \"library\",\n      \"bom-ref\": \"servlet\",\n"
                + "      \"group\": \"jakarta.servlet\",\n      \"name\": \"jakarta.servlet-api\",\n"
                + "      \"version\": \"" + version + "\",\n"
                + "      \"purl\": \"pkg:maven/jakarta.servlet/jakarta.servlet-api@" + version + "?type=jar\"\n    },"));
    }

    @Test
    void suppressionsAreFetchedFromAnUrlOnlyForWildFly() throws IOException {
        final String url = "https://example.org/suppressions.yaml";
        services.texts.put(url, suppressionsYaml("CVE-2024-3333"));

        // EAP SBOM: neither applied nor fetched
        scan(ScanOptions.builder().suppressions(url).build());
        assertThat(services.requested).doesNotContain(url);

        Files.writeString(sbom, Files.readString(sbom).replaceAll("(?s)\"metadata\": \\{.*?\\},\\s*\"components\"",
                "\"components\""));
        final ScanResult result = scan(ScanOptions.builder().suppressions(url).build());
        assertThat(services.requested).contains(url);
        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id).containsExactly("CVE-2024-1111");
    }

    @Test
    void unreachableSuppressionsAreNotFatal() throws IOException {
        Files.writeString(sbom, Files.readString(sbom).replaceAll("(?s)\"metadata\": \\{.*?\\},\\s*\"components\"",
                "\"components\""));
        services.failing.add("example.org");
        final ScanResult result = scan(ScanOptions.builder().suppressions("https://example.org/s.yaml").build());
        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id)
                .containsExactlyInAnyOrder("CVE-2024-1111", "CVE-2024-3333");
    }

    @Test
    void unreadableSuppressionsFileFailsTheScan() throws IOException {
        Files.writeString(sbom, Files.readString(sbom).replaceAll("(?s)\"metadata\": \\{.*?\\},\\s*\"components\"",
                "\"components\""));
        assertThatThrownBy(() -> scan(ScanOptions.builder().suppressions(dir.resolve("missing.yaml").toString()).build()))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("missing.yaml");
    }

    private String suppressions(final String cve) throws IOException {
        return Files.writeString(dir.resolve("suppressions.yaml"), suppressionsYaml(cve)).toString();
    }

    private static String suppressionsYaml(final String cve) {
        return ("""
                suppressions:
                - id: upstream-lib
                  type: cve-triage
                  match:
                    package-url: ^pkg:maven/com\\.acme/upstream\\-lib@.*$
                  suppress:
                    cves:
                    - %s
                """).formatted(cve);
    }

    @Test
    void vulnerabilitiesAreEnrichedWithKevAndEpss() throws IOException {
        services.documents.put("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                MAPPER.readTree("{\"vulnerabilities\":[{\"cveID\":\"CVE-2024-3333\",\"dateAdded\":\"2024-02-03\","
                        + "\"dueDate\":\"2024-02-24\",\"knownRansomwareCampaignUse\":\"Unknown\"}]}"));
        services.documents.put("https://api.first.org/data/v1/epss?cve=CVE-2024-2222,CVE-2024-3333", MAPPER.readTree(
                "{\"data\":[{\"cve\":\"CVE-2024-3333\",\"epss\":\"0.5\",\"percentile\":\"0.97\",\"date\":\"2026-12-10\"}]}"));

        final ScanResult result = scan(ScanOptions.builder().kev(true).epss(true).build());

        final VulnerabilityRecord exploited = find(result, "CVE-2024-3333");
        assertThat(exploited.knownExploited().dateAdded()).isEqualTo("2024-02-03");
        assertThat(exploited.epss().score()).isEqualTo(0.5);
        final VulnerabilityRecord other = find(result, "CVE-2024-2222");
        assertThat(other.knownExploited()).isNull();
        assertThat(other.epss()).isNull();
        assertThat(org.wildfly.cve.scanner.report.FindingsTable.lines(result)).anyMatch(l -> l.contains("CVE-2024-3333")
                && l.contains("50.0%") && l.contains("yes"));
    }

    @Test
    void exploitDataIsDisabledByDefault() {
        final ScanResult result = scan(ScanOptions.builder().build());
        assertThat(services.requested).noneMatch(u -> u.contains("cisa.gov") || u.contains("first.org"));
        assertThat(find(result, "CVE-2024-3333").knownExploited()).isNull();
        assertThat(find(result, "CVE-2024-3333").epss()).isNull();
    }

    @Test
    void kevAndEpssAreEnabledIndependently() throws IOException {
        services.documents.put("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                MAPPER.readTree("{\"vulnerabilities\":[{\"cveID\":\"CVE-2024-3333\",\"dateAdded\":\"2024-02-03\","
                        + "\"dueDate\":\"2024-02-24\",\"knownRansomwareCampaignUse\":\"Unknown\"}]}"));
        services.documents.put("https://api.first.org/data/v1/epss?cve=CVE-2024-2222,CVE-2024-3333", MAPPER.readTree(
                "{\"data\":[{\"cve\":\"CVE-2024-3333\",\"epss\":\"0.5\",\"percentile\":\"0.97\",\"date\":\"2026-12-10\"}]}"));

        final ScanResult kevOnly = scan(ScanOptions.builder().kev(true).build());
        assertThat(find(kevOnly, "CVE-2024-3333").knownExploited()).isNotNull();
        assertThat(find(kevOnly, "CVE-2024-3333").epss()).isNull();
        assertThat(services.requested).noneMatch(u -> u.contains("first.org"));

        services.requested.clear();
        final ScanResult epssOnly = scan(ScanOptions.builder().epss(true).build());
        assertThat(find(epssOnly, "CVE-2024-3333").epss()).isNotNull();
        assertThat(find(epssOnly, "CVE-2024-3333").knownExploited()).isNull();
        assertThat(services.requested).noneMatch(u -> u.contains("cisa.gov"));
    }

    private static final String NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?noRejected&cpeName="
            + "cpe:2.3:a:acme:nested:1.0:*:*:*:*:*:*:*";

    private String cpeMappings() throws IOException {
        return Files.writeString(dir.resolve("cpe-mappings.yaml"),
                "mappings:\n  \"com.acme:nested\": \"acme:nested\"\n  \"com.acme:upstream-lib\": \"acme:upstream\"\n")
                .toString();
    }

    private void nvdAnswer(final String cve) throws IOException {
        services.documents.put(NVD_URL, MAPPER.readTree("{\"vulnerabilities\":[{\"cve\":{\"id\":\"" + cve
                + "\",\"vulnStatus\":\"Analyzed\",\"published\":\"2024-05-06T00:00:00.000\","
                + "\"descriptions\":[{\"lang\":\"en\",\"value\":\"nested problem\"}],"
                + "\"metrics\":{\"cvssMetricV31\":[{\"cvssData\":{\"vectorString\":"
                + "\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N\",\"baseScore\":7.5,\"baseSeverity\":\"HIGH\"}}]},"
                + "\"weaknesses\":[{\"description\":[{\"lang\":\"en\",\"value\":\"CWE-200\"}]}]}}]}"));
    }

    @Test
    void nvdFallbackIsOffByDefault() throws IOException {
        nvdAnswer("CVE-2024-9999");
        final ScanResult result = scan(ScanOptions.builder().cpeMappings(cpeMappings()).build());
        assertThat(services.requested).noneMatch(u -> u.contains("nvd.nist.gov"));
        assertThat(find(result, "CVE-2024-9999")).isNull();
    }

    @Test
    void nvdFallbackOnlyAsksAboutComponentsOsvIsSilentFor() throws IOException {
        nvdAnswer("CVE-2024-9999");
        final ScanResult result = scan(
                ScanOptions.builder().nvdFallback(true).cpeMappings(cpeMappings()).build());

        // upstream-lib is mapped but OSV reported a vulnerability for it: NVD is not asked
        assertThat(services.requested).filteredOn(u -> u.contains("nvd.nist.gov")).containsExactly(NVD_URL);
        final VulnerabilityRecord found = find(result, "CVE-2024-9999");
        assertThat(found.cpeMatched()).isTrue();
        assertThat(found.source().name()).isEqualTo("NVD");
        assertThat(found.description()).isEqualTo("nested problem");
        assertThat(found.cwes()).containsExactly(200);
        assertThat(found.ratings()).hasSize(1);
        assertThat(found.affected()).extracting(a -> a.version()).containsExactly("1.0");
        // OSV findings are not marked
        assertThat(find(result, "CVE-2024-3333").cpeMatched()).isFalse();
        assertThat(org.wildfly.cve.scanner.report.FindingsTable.lines(result))
                .anyMatch(l -> l.startsWith("Lower confidence") && l.contains("CVE-2024-9999"));
    }

    @Test
    void cpeMatchedFindingsAreMarkedInTheEnrichedSbom() throws IOException {
        nvdAnswer("CVE-2024-9999");
        final Path output = dir.resolve("out.json");
        new CveScanner(ScanOptions.builder().nvdFallback(true).cpeMappings(cpeMappings()).build(),
                services, ResponseCache.disabled()).scan(dir, output);
        final JsonNode vulnerability = java.util.stream.StreamSupport
                .stream(MAPPER.readTree(output.toFile()).path("vulnerabilities").spliterator(), false)
                .filter(v -> "CVE-2024-9999".equals(v.path("id").asText())).findFirst().orElseThrow();
        assertThat(vulnerability.path("properties").toString()).contains("wildfly-antenna:detection")
                .contains("nvd-cpe-match");
    }

    @Test
    void suppressionsApplyToNvdFindings() throws IOException {
        Files.writeString(sbom, Files.readString(sbom).replaceAll("(?s)\"metadata\": \\{.*?\\},\\s*\"components\"",
                "\"components\""));
        nvdAnswer("CVE-2024-9999");
        final String rules = Files.writeString(dir.resolve("s.yaml"), """
                suppressions:
                - id: nested
                  type: cve-triage
                  match:
                    package-url: ^pkg:maven/com\\.acme/nested@.*$
                  suppress:
                    cves:
                    - CVE-2024-9999
                """).toString();
        final ScanResult result = scan(ScanOptions.builder().nvdFallback(true).cpeMappings(cpeMappings())
                .suppressions(rules).build());
        assertThat(find(result, "CVE-2024-9999")).isNull();
    }

    @Test
    void unreachableNvdIsNotFatal() throws IOException {
        services.failing.add("nvd.nist.gov");
        final ScanResult result = scan(
                ScanOptions.builder().nvdFallback(true).cpeMappings(cpeMappings()).build());
        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id)
                .containsExactlyInAnyOrder("CVE-2024-2222", "CVE-2024-3333");
    }

    @Test
    void nvdFallbackReportsItsProgress() throws IOException {
        nvdAnswer("CVE-2024-9999");
        final List<String> progress = new ArrayList<>();
        scan(ScanOptions.builder().nvdFallback(true).cpeMappings(cpeMappings()).log(new ScanLog() {
            @Override
            public void info(final String message) {
            }

            @Override
            public void progress(final String message) {
                progress.add(message);
            }

            @Override
            public void warn(final String message) {
            }

            @Override
            public void debug(final String message) {
            }
        }).build());

        assertThat(progress).anyMatch(m -> m.startsWith("Asking NVD about 1 components") && m.contains("at least 7 s")
                && m.contains("NVD_API_KEY"));
        assertThat(progress).contains("  NVD lookups: 1/1 (100%)");
    }

    @Test
    void failedLookupsAreSkipped() {
        services.failing.add("CVE-2024-2222");
        final ScanResult result = scan(ScanOptions.builder().build());
        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id).containsExactly("CVE-2024-3333");
    }

    @Test
    void throttledLookupsAreReportedByASingleWarning() {
        services.forbidden.add("cve.json?package=");
        services.packageCves("other-lib", "CVE-2024-4444");
        final List<String> warnings = new ArrayList<>();
        final ScanResult result = scan(ScanOptions.builder().log(new ScanLog() {
            @Override
            public void info(final String message) {
            }

            @Override
            public void warn(final String message) {
                warnings.add(message);
            }

            @Override
            public void debug(final String message) {
            }
        }).build());

        assertThat(warnings).hasSize(1);
        assertThat(warnings.get(0)).contains("request rate").contains("HTTP 403").contains("incomplete");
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
        assertThat(written.path("metadata").path("tools").path("components").toString()).contains("wildfly-antenna");
    }

    private static final String VDR_TAG = "temurin-vdr-08-12-2026-1";
    private static final String VDR_RELEASES = "https://github.com/adoptium/temurin-vdr-generator/releases/";

    /** The Temurin VDR: CVE-2024-3333 (also reported by OSV on a library) and CVE-2026-0002, both up to 21.0.9. */
    private void vdr() throws IOException {
        services.latestTag = VDR_TAG;
        services.documents.put(VDR_RELEASES + "download/" + VDR_TAG + "/" + VDR_TAG + ".json", MAPPER.readTree("""
                {"vulnerabilities": [
                  {"id": "CVE-2024-3333", "description": "also in the JDK", "published": "2024-07-16T00:00:00+00:00",
                   "affects": [{"ref": "pkg:github/openjdk/jdk", "versions": [{"range": "vers:generic/21.0.9|17.0.17|11.0.30"}]}],
                   "ratings": []},
                  {"id": "CVE-2026-0002", "description": "jdk only", "published": "2026-01-20T00:00:00+00:00",
                   "affects": [{"ref": "pkg:github/openjdk/jdk", "versions": [{"range": "vers:generic/21.0.9"}]}],
                   "ratings": [{"method": "CVSSv31", "score": 3.1,
                     "source": {"name": "OpenJDK Vulnerability", "url": "https://openjdk.org/groups/vulnerability/advisories/2026-01-20"}}]}
                ]}
                """));
    }

    /** The Adoptium list of the Temurin releases of a feature release. */
    private void adoptium(final int feature, final String... openjdkVersions) {
        final ObjectNode root = JsonNodeFactory.instance.objectNode();
        final ArrayNode array = root.putArray("versions");
        for (String version : openjdkVersions) {
            array.addObject().put("openjdk_version", version);
        }
        services.documents.put("https://api.adoptium.net/v3/info/release_versions?release_type=ga&page_size=100"
                + "&sort_order=DESC&version=%5B" + feature + "," + (feature + 1) + ")", root);
    }

    private static java.util.stream.Stream<JsonNode> stream(final JsonNode array) {
        return java.util.stream.StreamSupport.stream(array.spliterator(), false);
    }

    private static org.wildfly.cve.scanner.jvm.JvmSpec jvm(final String value) {
        return org.wildfly.cve.scanner.jvm.JvmSpec.parse(value);
    }

    private static final String OPENJDK_21_CPE = "cpe:/a:redhat:openjdk:21";

    /** The VEX document of an OpenJDK CVE: stream 21 fixed in the given builds. */
    private static JsonNode openJdkVex(final String cve, final String... fixedBuilds) throws IOException {
        final StringBuilder fixed = new StringBuilder();
        for (String build : fixedBuilds) {
            fixed.append(fixed.length() == 0 ? "" : ",")
                    .append("\"openjdk-21:java-21-openjdk.portable.jdk.x86_64.tar.xz-0:").append(build).append("\"");
        }
        return MAPPER.readTree("""
                {"product_tree": {"branches": [{"product": {"product_id": "openjdk-21",
                    "product_identification_helper": {"cpe": "%s"}}}]},
                 "vulnerabilities": [{"cve": "%s", "notes": [{"category": "description", "text": "Description of %s"}],
                    "product_status": {"fixed": [%s]},
                    "remediations": [{"category": "vendor_fix", "url": "https://access.redhat.com/errata/RHSA-2026:1",
                        "product_ids": [%s]}]}]}
                """.formatted(OPENJDK_21_CPE, cve, cve, fixed, fixed));
    }

    @Test
    void aRedHatJvmIsScannedWithTheVexDocumentsOfItsPackage() throws IOException {
        // CVE-2024-3333 is also reported by OSV on a library
        services.packageCves("java-21-openjdk", "CVE-2024-3333", "CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0005");
        services.vex("CVE-2024-3333", openJdkVex("CVE-2024-3333", "21.0.13.1.2-1.0"));
        services.vex("CVE-2026-0003", openJdkVex("CVE-2026-0003", "21.0.11.0.10-1"));
        services.vex("CVE-2026-0004", openJdkVex("CVE-2026-0004", "21.0.10.0.7-1"));
        services.vex("CVE-2026-0005", openJdkVex("CVE-2026-0005", "21.0.12.0.7-1"));

        final ScanResult result = scan(ScanOptions.builder().jvm(jvm("redhat:21.0.11.0.10")).build());

        assertThat(result.jvm()).isNotNull();
        // 0003 is fixed in this very version and 0004 before it: not affected
        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id)
                .containsExactlyInAnyOrder("CVE-2024-2222", "CVE-2024-3333", "CVE-2026-0005");
        assertThat(result.affectedComponents()).contains(result.jvm());
        final VulnerabilityRecord jdkOnly = find(result, "CVE-2026-0005");
        assertThat(jdkOnly.affected()).singleElement().satisfies(a -> {
            assertThat(a.bomRef()).isEqualTo(result.jvm().bomRef());
            assertThat(a.fixedVersion()).isEqualTo("21.0.12.0.7-1");
        });
        assertThat(jdkOnly.analysis().state()).isEqualTo(AnalysisState.IN_TRIAGE);
        // the CVE the library has is one record, the JVM is added to it
        assertThat(find(result, "CVE-2024-3333").affected()).extracting(a -> a.bomRef())
                .contains(result.jvm().bomRef()).hasSize(2);
        assertThat(services.requested).anyMatch(u -> u.endsWith("package=java-21-openjdk"));
    }

    @Test
    void aRedHatJvmFixedByItsBuildHasNoFindings() throws IOException {
        services.packageCves("java-21-openjdk", "CVE-2026-0003", "CVE-2026-0006");
        services.vex("CVE-2026-0003", openJdkVex("CVE-2026-0003", "21.0.11.0.10-1"));
        services.vex("CVE-2026-0006", openJdkVex("CVE-2026-0006", "21.0.13.1.2-1.0"));

        final ScanResult result = scan(ScanOptions.builder().jvm(jvm("redhat:21.0.13.1.2")).build());

        assertThat(result.jvm()).isNotNull();
        assertThat(result.affectedComponents()).doesNotContain(result.jvm());
    }

    @Test
    void anUnreachableRedHatLeavesTheRedHatJvmUnscanned() {
        services.failing.add("package=java-21-openjdk");
        final ScanResult result = scan(ScanOptions.builder().jvm(jvm("redhat:21.0.11.0.10")).build());

        assertThat(result.jvm()).isNull();
        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id)
                .containsExactlyInAnyOrder("CVE-2024-2222", "CVE-2024-3333");
    }

    @Test
    void aRedHatJvmThatIsNoKnownBuildIsNotScanned() throws IOException {
        services.packageCves("java-21-openjdk", "CVE-2026-0003", "CVE-2026-0004");
        services.vex("CVE-2026-0003", openJdkVex("CVE-2026-0003", "21.0.11.0.10-1"));
        services.vex("CVE-2026-0004", openJdkVex("CVE-2026-0004", "21.0.13.1.2-1.0"));

        final ScanResult invented = scan(ScanOptions.builder().jvm(jvm("redhat:21.0.12.3.4")).log(recording()).build());

        assertThat(invented.jvm()).isNull();
        assertThat(invented.vulnerabilities()).extracting(VulnerabilityRecord::id)
                .containsExactlyInAnyOrder("CVE-2024-2222", "CVE-2024-3333");
        assertThat(warnings).anyMatch(w -> w.contains("redhat:21.0.12.3.4 not scanned")
                && w.contains("is not a build of the Red Hat build of OpenJDK 21"));
    }

    @Test
    void aRedHatJvmDoesNotUseTheCommunityData() throws IOException {
        vdr();
        services.packageCves("java-21-openjdk", "CVE-2026-0003");
        services.vex("CVE-2026-0003", openJdkVex("CVE-2026-0003", "21.0.11.0.10-1", "21.0.13.1.2-1.0"));

        scan(ScanOptions.builder().jvm(jvm("redhat:21.0.11.0.10")).build());

        assertThat(services.requested).noneMatch(u -> u.contains("temurin-vdr-generator"));
    }

    @Test
    void jvmIsNotScannedUnlessTheOptionsNameOne() {
        final ScanResult result = scan(ScanOptions.builder().build());

        assertThat(result.jvm()).isNull();
        assertThat(services.requested).noneMatch(u -> u.contains("temurin-vdr-generator"));
    }

    @Test
    void jvmVulnerabilitiesAreAddedAndSharedOnesAreNotListedTwice() throws IOException {
        vdr();
        adoptium(21, "21.0.13+9-LTS", "21.0.7+6-LTS");
        final ScanResult result = scan(ScanOptions.builder().jvm(jvm("temurin:21.0.7")).build());

        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id)
                .containsExactlyInAnyOrder("CVE-2024-2222", "CVE-2024-3333", "CVE-2026-0002");
        assertThat(result.jvm()).isNotNull();

        // The library and the JVM are both affected by the shared CVE
        final VulnerabilityRecord shared = find(result, "CVE-2024-3333");
        assertThat(shared.affected()).extracting(a -> a.bomRef())
                .contains(result.jvm().bomRef()).hasSize(2);

        final VulnerabilityRecord jdkOnly = find(result, "CVE-2026-0002");
        assertThat(jdkOnly.affected()).extracting(a -> a.bomRef()).containsExactly(result.jvm().bomRef());
        assertThat(result.affectedComponents()).contains(result.jvm());
    }

    @Test
    void aTemurinJvmThatDoesNotExistIsNotScanned() throws IOException {
        vdr();
        adoptium(21, "21.0.13+9-LTS", "21.0.7+6-LTS", "21+35-LTS");

        final ScanResult beyond = scan(ScanOptions.builder().jvm(jvm("temurin:21.0.99")).log(recording()).build());
        final ScanResult between = scan(ScanOptions.builder().jvm(jvm("temurin:21.0.8")).log(recording()).build());

        assertThat(beyond.jvm()).isNull();
        assertThat(between.jvm()).isNull();
        assertThat(between.vulnerabilities()).extracting(VulnerabilityRecord::id)
                .containsExactlyInAnyOrder("CVE-2024-2222", "CVE-2024-3333");
        assertThat(warnings).anyMatch(w -> w.contains("temurin:21.0.8 not scanned")
                && w.contains("not a version of OpenJDK 21"));
        assertThat(services.requested).noneMatch(u -> u.contains("temurin-vdr-generator"));
    }

    @Test
    void aTemurinJvmIsFoundWhateverTheNotationOfItsVersion() throws IOException {
        vdr();
        adoptium(21, "21.0.13.1+2-LTS", "21+35-LTS");

        assertThat(scan(ScanOptions.builder().jvm(jvm("temurin:21.0.13.1+2-LTS")).build()).jvm()).isNotNull();
        assertThat(scan(ScanOptions.builder().jvm(jvm("temurin:21.0.13.1")).build()).jvm()).isNotNull();
        assertThat(scan(ScanOptions.builder().jvm(jvm("temurin:21")).build()).jvm()).isNotNull();
    }

    @Test
    void anyOpenJdkBuildIsScannedWithTheVdrByItsVersion() throws IOException {
        vdr();
        adoptium(21, "21.0.13+9-LTS", "21.0.7+6-LTS");

        final ScanResult result = scan(ScanOptions.builder().jvm(jvm("openjdk:21.0.7")).log(recording()).build());
        final ScanResult missing = scan(ScanOptions.builder().jvm(jvm("openjdk:21.0.8")).log(recording()).build());

        assertThat(result.jvm()).isNotNull();
        assertThat(result.jvm().name()).isEqualTo("openjdk");
        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id).contains("CVE-2026-0002");
        assertThat(missing.jvm()).isNull();
        assertThat(warnings).anyMatch(w -> w.contains("openjdk:21.0.8 not scanned")
                && w.contains("not a version of OpenJDK 21"));
        assertThat(services.requested).noneMatch(u -> u.contains("redhat.com") && u.contains("openjdk"));
    }

    @Test
    void theBuildOfAJvmIsNotCompared() throws IOException {
        vdr();
        adoptium(21, "21.0.13.1+2-LTS");

        assertThat(scan(ScanOptions.builder().jvm(jvm("temurin:21.0.13.1+2-LTS")).build()).jvm()).isNotNull();
        assertThat(scan(ScanOptions.builder().jvm(jvm("temurin:21.0.13.1+100")).build()).jvm()).isNotNull();
        assertThat(scan(ScanOptions.builder().jvm(jvm("temurin:21.0.13.1-foo")).build()).jvm()).isNotNull();
    }

    @Test
    void onlyTheReleaseOfATemurinJvmIsCheckedBefore17() throws IOException {
        vdr();
        adoptium(11, "11.0.33.1+1", "11.0.12+7");

        assertThat(scan(ScanOptions.builder().jvm(jvm("temurin:11.0.99")).log(recording()).build()).jvm()).isNotNull();
        assertThat(warnings).noneMatch(w -> w.contains("known to Adoptium"));
    }

    @Test
    void aTemurinReleaseThatDoesNotExistIsNotScanned() throws IOException {
        vdr();

        final ScanResult result = scan(ScanOptions.builder().jvm(jvm("temurin:2")).log(recording()).build());

        assertThat(result.jvm()).isNull();
        assertThat(warnings).anyMatch(w -> w.contains("temurin:2 not scanned") && w.contains("no release 2"));
        assertThat(services.requested).noneMatch(u -> u.contains("temurin-vdr-generator"));
    }

    @Test
    void aTemurinJvmIsScannedWithAWarningWhenItsVersionCannotBeChecked() throws IOException {
        vdr();
        services.failing.add("api.adoptium.net");

        final ScanResult result = scan(ScanOptions.builder().jvm(jvm("temurin:21.0.7")).log(recording()).build());

        assertThat(result.jvm()).isNotNull();
        assertThat(warnings).anyMatch(w -> w.contains("could not be checked"));
    }

    @Test
    void aJvmBeyondTheLastAffectedVersionHasNoFindings() throws IOException {
        vdr();
        adoptium(21, "21.0.10+7-LTS");
        final ScanResult result = scan(ScanOptions.builder().jvm(jvm("temurin:21.0.10")).build());

        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id)
                .containsExactlyInAnyOrder("CVE-2024-2222", "CVE-2024-3333");
        assertThat(find(result, "CVE-2024-3333").affected()).hasSize(1);
        assertThat(result.affectedComponents()).doesNotContain(result.jvm());
    }

    @Test
    void anUnreachableVdrLeavesTheJvmUnscanned() {
        services.failing.add("temurin-vdr-generator");
        final ScanResult result = scan(ScanOptions.builder().jvm(jvm("temurin:21.0.7")).build());

        assertThat(result.jvm()).isNull();
        assertThat(result.vulnerabilities()).extracting(VulnerabilityRecord::id)
                .containsExactlyInAnyOrder("CVE-2024-2222", "CVE-2024-3333");
    }

    @Test
    void theJvmIsRecordedInTheEnrichedSbom() throws IOException {
        vdr();
        adoptium(21, "21.0.7+6-LTS");
        final Path output = dir.resolve("out.json");
        final ScanResult result = new CveScanner(ScanOptions.builder().jvm(jvm("temurin:21.0.7")).build(), services,
                ResponseCache.disabled()).scan(dir, output);

        final JsonNode written = MAPPER.readTree(output.toFile());
        final JsonNode platform = stream(written.path("components"))
                .filter(c -> result.jvm().bomRef().equals(c.path("bom-ref").asText())).findFirst().orElseThrow();
        assertThat(platform.path("type").asText()).isEqualTo("platform");
        assertThat(platform.path("purl").asText()).startsWith("pkg:generic/temurin/openjdk@21.0.7");
        assertThat(stream(written.path("vulnerabilities"))
                .filter(v -> "CVE-2026-0002".equals(v.path("id").asText())).findFirst().orElseThrow()
                .path("affects").get(0).path("ref").asText()).isEqualTo(result.jvm().bomRef());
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
        final List<String> forbidden = new ArrayList<>();
        final List<String> requested = new ArrayList<>();
        final Map<String, String> texts = new HashMap<>();
        String latestTag;

        @Override
        public synchronized Optional<String> redirectLocation(final URI uri) {
            final String url = uri.toString();
            requested.add(url);
            if (failing.stream().anyMatch(f -> url.toLowerCase().contains(f.toLowerCase()))) {
                throw new org.wildfly.cve.scanner.LookupException("HTTP 500 from " + url);
            }
            return Optional.ofNullable(latestTag).map(t -> VDR_RELEASES + "tag/" + t);
        }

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
            if (forbidden.stream().anyMatch(url::contains)) {
                throw new org.wildfly.cve.scanner.LookupException("HTTP 403 from " + url, 403);
            }
            return Optional.ofNullable(documents.get(url));
        }

        @Override
        public synchronized Optional<String> getText(final URI uri) {
            final String url = uri.toString();
            requested.add(url);
            if (failing.stream().anyMatch(f -> url.toLowerCase().contains(f.toLowerCase()))) {
                throw new org.wildfly.cve.scanner.LookupException("HTTP 500 from " + url);
            }
            return Optional.ofNullable(texts.get(url));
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
