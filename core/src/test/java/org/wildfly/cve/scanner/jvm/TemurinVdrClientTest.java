/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.jvm;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.cache.CacheAges;
import org.wildfly.cve.scanner.cache.DiskResponseCache;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.http.JsonHttpClient;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;

class TemurinVdrClientTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String RELEASES = "https://github.com/adoptium/temurin-vdr-generator/releases/";
    private static final String TAG = "temurin-vdr-08-12-2026-48056159636";

    /** CVE-A: 21 up to 21.0.7. CVE-B: 21 up to 21.0.9, 17 up to 17.0.17. CVE-C: 8 only. CVE-D (twice): no range. */
    private static final String VDR = """
            {"vulnerabilities": [
              {"id": "CVE-2025-0001", "description": "first", "published": "2025-07-15T00:00:00+00:00",
               "affects": [{"ref": "pkg:github/openjdk/jdk", "versions": [{"range": "vers:generic/11.0.27|17.0.15|21.0.7|24.0.1|8u452"}]}],
               "ratings": [
                 {"method": "CVSSv31", "score": 7.5,
                  "source": {"name": "nvd@nist.gov", "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-0001"},
                  "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"},
                 {"method": "CVSSv31", "score": 7.5,
                  "source": {"name": "OpenJDK Vulnerability", "url": "https://openjdk.org/groups/vulnerability/advisories/2025-07-15"}}]},
              {"id": "CVE-2026-0002", "description": "second", "published": "2026-01-20T00:00:00+00:00",
               "affects": [{"ref": "pkg:github/openjdk/jdk", "versions": [{"range": "vers:generic/17.0.17|21.0.9|21.0.8|25.0.1"}]}],
               "ratings": [{"method": "CVSSv31", "score": 3.1,
                  "source": {"name": "OpenJDK Vulnerability", "url": "https://openjdk.org/groups/vulnerability/advisories/2026-01-20"}}]},
              {"id": "CVE-2026-0003", "description": "legacy", "published": "2026-01-20T00:00:00+00:00",
               "affects": [{"ref": "pkg:github/openjdk/jdk", "versions": [{"range": "vers:generic/8u472"}]}], "ratings": []},
              {"id": "CVE-2020-0004", "description": "no range", "published": "2021-01-19T00:00:00+00:00",
               "affects": [{"ref": "pkg:github/openjdk/jdk"}], "ratings": []},
              {"id": "CVE-2020-0004", "description": "no range", "published": "2020-10-20T00:00:00+00:00",
               "affects": [{"ref": "pkg:github/openjdk/jdk", "versions": [{"range": "vers:generic/11.0.8"}]}], "ratings": []}
            ]}
            """;

    @TempDir
    Path dir;

    private final List<String> warnings = new ArrayList<>();
    private final ScanLog log = new ScanLog() {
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

    private Github github;
    private ResponseCache cache;

    /** Answers the redirection of the latest release and the report. */
    private static final class Github implements JsonHttpClient {
        final List<String> requested = new ArrayList<>();
        String latest = TAG;
        String report = VDR;
        boolean failing;

        @Override
        public Optional<String> redirectLocation(final URI uri) {
            requested.add(uri.toString());
            if (failing) {
                throw new LookupException("HTTP 503");
            }
            return Optional.of(RELEASES + "tag/" + latest);
        }

        @Override
        public Optional<JsonNode> get(final URI uri) {
            requested.add(uri.toString());
            if (failing) {
                throw new LookupException("HTTP 503");
            }
            try {
                return Optional.of(MAPPER.readTree(report));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        @Override
        public JsonNode post(final URI uri, final JsonNode body) {
            throw new UnsupportedOperationException();
        }

        long downloads() {
            return requested.stream().filter(u -> u.endsWith(".json")).count();
        }
    }

    @BeforeEach
    void setUp() {
        github = new Github();
        cache = new DiskResponseCache(dir);
    }

    private TemurinVdrClient client() {
        return new TemurinVdrClient(github, cache, log, Duration.ofHours(24));
    }

    private static JvmVersion v(final String version) {
        return JvmVersion.parse(version).orElseThrow();
    }

    @Test
    void downloadsTheLatestReleaseWithoutTheGithubApi() {
        final TemurinVdr vdr = client().latest();

        assertThat(vdr.tag()).isEqualTo(TAG);
        assertThat(github.requested).containsExactly(RELEASES + "latest", RELEASES + "download/" + TAG + "/" + TAG + ".json");
        assertThat(github.requested).noneMatch(u -> u.contains("api.github.com"));
    }

    @Test
    void keepsTheHighestVersionOfEachFeatureRelease() {
        final TemurinVdr vdr = client().latest();

        final TemurinVdr.Vulnerability second = vdr.vulnerabilities().stream()
                .filter(x -> x.id().equals("CVE-2026-0002")).findFirst().orElseThrow();
        // 21.0.9 and 21.0.8 are listed, in this order: the last affected one is the highest
        assertThat(second.lastAffected()).containsEntry(21, v("21.0.9")).containsEntry(17, v("17.0.17"))
                .containsEntry(25, v("25.0.1"));
    }

    @Test
    void aJvmIsAffectedUpToTheLastAffectedVersionOfItsRelease() {
        final TemurinVdr vdr = client().latest();

        assertThat(ids(vdr, "21.0.7")).containsExactly("CVE-2025-0001", "CVE-2026-0002");
        assertThat(ids(vdr, "21.0.5")).containsExactly("CVE-2025-0001", "CVE-2026-0002");
        assertThat(ids(vdr, "21.0.8")).containsExactly("CVE-2026-0002");
        assertThat(ids(vdr, "21.0.9")).containsExactly("CVE-2026-0002");
        assertThat(ids(vdr, "21.0.10")).isEmpty();
        assertThat(ids(vdr, "17.0.15")).containsExactly("CVE-2025-0001", "CVE-2026-0002");
        assertThat(ids(vdr, "17.0.16")).containsExactly("CVE-2026-0002");
        assertThat(ids(vdr, "17.0.18")).isEmpty();
    }

    @Test
    void java8InEitherNotationMatches() {
        final TemurinVdr vdr = client().latest();

        assertThat(ids(vdr, "8u452")).containsExactly("CVE-2025-0001", "CVE-2026-0003");
        assertThat(ids(vdr, "1.8.0_452")).containsExactly("CVE-2025-0001", "CVE-2026-0003");
        assertThat(ids(vdr, "8u472")).containsExactly("CVE-2026-0003");
        assertThat(ids(vdr, "8u473")).isEmpty();
    }

    @Test
    void aVulnerabilityListedTwiceKeepsTheEntryWithARange() {
        final TemurinVdr vdr = client().latest();

        assertThat(vdr.vulnerabilities()).filteredOn(x -> x.id().equals("CVE-2020-0004")).hasSize(1);
        assertThat(ids(vdr, "11.0.8")).contains("CVE-2020-0004");
    }

    @Test
    void aReleaseNoVulnerabilityListsIsNotCovered() {
        final TemurinVdr vdr = client().latest();

        assertThat(vdr.covers(21)).isTrue();
        assertThat(vdr.covers(8)).isTrue();
        assertThat(vdr.covers(22)).isFalse();
        assertThat(vdr.covers(23)).isFalse();
    }

    @Test
    void theOpenJdkRatingComesFirst() {
        final TemurinVdr.Vulnerability first = client().latest().vulnerabilities().get(0);

        assertThat(first.ratings()).extracting(TemurinVdr.Rating::source)
                .containsExactly("OpenJDK Vulnerability", "nvd@nist.gov");
        assertThat(first.ratings().get(1).vector()).isEqualTo("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H");
    }

    @Test
    void aCachedReportIsUsedWithoutAnyRequest() {
        client().latest();
        github.requested.clear();

        assertThat(client().latest().tag()).isEqualTo(TAG);
        assertThat(github.requested).isEmpty();
    }

    @Test
    void anExpiredReportIsNotDownloadedAgainWhenTheLatestTagIsTheSame() throws Exception {
        client().latest();
        CacheAges.age(dir, Duration.ofDays(2));
        github.requested.clear();

        assertThat(client().latest().tag()).isEqualTo(TAG);
        assertThat(github.requested).containsExactly(RELEASES + "latest");

        // and the check is recorded: the next scan does not ask again
        github.requested.clear();
        client().latest();
        assertThat(github.requested).isEmpty();
    }

    @Test
    void aNewReleaseIsDownloaded() throws Exception {
        client().latest();
        CacheAges.age(dir, Duration.ofDays(2));
        github.requested.clear();
        github.latest = "temurin-vdr-09-12-2026-1";
        github.report = VDR.replace("\"first\"", "\"updated\"");

        final TemurinVdr vdr = client().latest();

        assertThat(vdr.tag()).isEqualTo("temurin-vdr-09-12-2026-1");
        assertThat(vdr.vulnerabilities().get(0).description()).isEqualTo("updated");
        assertThat(github.downloads()).isEqualTo(1);
    }

    @Test
    void theLastCopyIsUsedWithAWarningWhenGithubCannotBeReached() throws Exception {
        client().latest();
        CacheAges.age(dir, Duration.ofDays(30));
        github.failing = true;

        assertThat(client().latest().tag()).isEqualTo(TAG);
        assertThat(warnings).singleElement().asString().contains("using the last copy").contains(TAG);
    }

    @Test
    void failsWhenGithubCannotBeReachedAndNothingIsCached() {
        github.failing = true;

        assertThatThrownBy(() -> client().latest()).isInstanceOf(LookupException.class);
    }

    private static List<String> ids(final TemurinVdr vdr, final String jvm) {
        return vdr.affecting(v(jvm)).stream().map(TemurinVdr.Vulnerability::id).toList();
    }

    @Test
    void theFindingsOfAJvmDescribeTheVulnerability() {
        final JvmScanner scanner = new JvmScanner(client(), log);

        final JvmScanner.Findings findings = scanner.scan(JvmSpec.parse("temurin:21.0.7")).orElseThrow();

        assertThat(findings.vulnerabilities()).extracting(VulnerabilityRecord::id)
                .containsExactly("CVE-2025-0001", "CVE-2026-0002");
        final VulnerabilityRecord first = findings.vulnerabilities().get(0);
        assertThat(first.detection()).isEqualTo(JvmScanner.DETECTION);
        assertThat(first.description()).isEqualTo("first");
        assertThat(first.advisories()).singleElement().satisfies(a -> {
            assertThat(a.title()).isEqualTo("OpenJDK advisory 2025-07-15");
            assertThat(a.url()).isEqualTo("https://openjdk.org/groups/vulnerability/advisories/2025-07-15");
        });
        assertThat(first.ratings()).extracting(r -> r.score()).containsExactly(7.5, 7.5);
        assertThat(first.ratings().get(1).vector()).isEqualTo("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H");
        assertThat(first.affected()).singleElement().satisfies(a -> {
            assertThat(a.bomRef()).isEqualTo(findings.jvm().bomRef());
            assertThat(a.version()).isEqualTo("21.0.7");
            assertThat(a.fixedVersion()).isNull();
        });
        assertThat(findings.jvm().purl()).isEqualTo("pkg:generic/temurin/openjdk@21.0.7");
    }

    @Test
    void theVendorDoesNotChangeTheCommunityResult() {
        final JvmScanner scanner = new JvmScanner(client(), log);

        for (String jvm : new String[] { "temurin:21.0.7", "zulu:21.0.7", "corretto:21.0.7", "oracle:21.0.7" }) {
            assertThat(scanner.scan(JvmSpec.parse(jvm)).orElseThrow().vulnerabilities())
                    .extracting(VulnerabilityRecord::id).as(jvm).containsExactly("CVE-2025-0001", "CVE-2026-0002");
        }
    }

    @Test
    void aReleaseWithoutDataIsNotScannedAndNeverReportedClean() {
        final JvmScanner scanner = new JvmScanner(client(), log);

        assertThat(scanner.scan(JvmSpec.parse("temurin:22.0.1"))).isEmpty();
        assertThat(warnings).singleElement().asString()
                .contains("temurin:22.0.1 not scanned").contains("no data for release 22");
    }

    @Test
    void aRedHatBuildIsNotScannedWithTheCommunityData() {
        final JvmScanner scanner = new JvmScanner(client(), log);

        assertThat(scanner.scan(JvmSpec.parse("redhat:21.0.7"))).isEmpty();
        assertThat(warnings).singleElement().asString().contains("redhat:21.0.7 not scanned");
        assertThat(github.requested).isEmpty();
    }

    @Test
    void aReportThatCannotBeFetchedIsNotScanned() {
        github.failing = true;
        final JvmScanner scanner = new JvmScanner(client(), log);

        assertThat(scanner.scan(JvmSpec.parse("temurin:21.0.7"))).isEmpty();
        assertThat(warnings).singleElement().asString().contains("not scanned").contains("not available");
    }
}
