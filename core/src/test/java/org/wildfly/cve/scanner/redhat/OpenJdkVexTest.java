/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.redhat;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.cache.DiskResponseCache;
import org.wildfly.cve.scanner.http.JsonHttpClient;
import org.wildfly.cve.scanner.model.ScoringMethod;
import org.wildfly.cve.scanner.model.Severity;

class OpenJdkVexTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /**
     * The shape of the document of an OpenJDK CVE: the streams are products with a CPE, the packages of the RHEL streams
     * are listed too, and so are the platform variants of a stream (windows).
     */
    static final String DOCUMENT = """
            {
              "document": {"tracking": {"initial_release_date": "2026-04-21T00:00:00+00:00"}},
              "product_tree": {"branches": [{"branches": [
                {"product": {"product_id": "openjdk-1.8", "product_identification_helper": {"cpe": "cpe:/a:redhat:openjdk:1.8"}}},
                {"product": {"product_id": "openjdk-17", "product_identification_helper": {"cpe": "cpe:/a:redhat:openjdk:17"}}},
                {"product": {"product_id": "openjdk-21", "product_identification_helper": {"cpe": "cpe:/a:redhat:openjdk:21"}}},
                {"product": {"product_id": "openjdk-21::windows", "product_identification_helper": {"cpe": "cpe:/a:redhat:openjdk:21::windows"}}},
                {"product": {"product_id": "openjdk-25", "product_identification_helper": {"cpe": "cpe:/a:redhat:openjdk:25"}}},
                {"product": {"product_id": "openjdk-11-els.els", "product_identification_helper": {"cpe": "cpe:/a:redhat:openjdk_els:11"}}},
                {"product": {"product_id": "rhel-9.8.z", "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:9"}}}
              ]}]},
              "vulnerabilities": [{
                "cve": "CVE-2026-1000",
                "title": "OpenJDK: something",
                "notes": [{"category": "description", "text": "A flaw in OpenJDK"}],
                "cwe": {"id": "CWE-400"},
                "scores": [{"cvss_v3": {"baseScore": 5.3, "baseSeverity": "MEDIUM", "version": "3.1",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}}],
                "product_status": {
                  "fixed": [
                    "openjdk-21:java-21-openjdk.portable.jdk.x86_64.tar.xz-0:21.0.13.1.2-1.0",
                    "openjdk-21:java-21-openjdk.portable.jre.x86_64.tar.xz-0:21.0.13.1.2-1.0",
                    "openjdk-21:java-21-openjdk.portable.jdk.x86_64.tar.xz-0:21.0.11.0.10-1",
                    "openjdk-21::windows:java-21-openjdk.win.jdk.x86_64.zip-0:21.0.7.0.6-1",
                    "openjdk-25:java-25-openjdk.portable.jdk.x86_64.tar.xz-0:25.0.5.1.2-1.0",
                    "openjdk-17:java-17-openjdk.portable.jdk.el.x86_64.tar.xz-0:17.0.21.1.2-2",
                    "rhel-9.8.z::AppStream:java-21-openjdk-1:21.0.99.0.1-1.el9.src"
                  ],
                  "known_affected": [
                    "openjdk-21:java-21-openjdk-portable/java-21-openjdk-portable",
                    "openjdk-1.8:java-1.8.0-openjdk-windows.src"
                  ],
                  "known_not_affected": [
                    "openjdk-21:java-21-openjdk-portable/java-21-openjdk-portable-docs"
                  ]
                },
                "remediations": [
                  {"category": "vendor_fix", "url": "https://access.redhat.com/errata/RHSA-2026:1111",
                   "details": "Apply advisory RHSA-2026:1111",
                   "product_ids": ["openjdk-21:java-21-openjdk.portable.jdk.x86_64.tar.xz-0:21.0.13.1.2-1.0",
                                   "openjdk-21:java-21-openjdk.portable.jre.x86_64.tar.xz-0:21.0.13.1.2-1.0"]},
                  {"category": "vendor_fix", "url": "https://access.redhat.com/errata/RHSA-2026:900",
                   "details": "Apply advisory RHSA-2026:900",
                   "product_ids": ["openjdk-21:java-21-openjdk.portable.jdk.x86_64.tar.xz-0:21.0.11.0.10-1"]},
                  {"category": "workaround", "details": "Mitigation is either not available",
                   "product_ids": ["openjdk-21:java-21-openjdk-portable/java-21-openjdk-portable"]}
                ]
              }]
            }
            """;

    @TempDir
    Path dir;

    private static OpenJdkVex reduced() throws Exception {
        return OpenJdkVex.fromReduced(OpenJdkVex.reduce("CVE-2026-1000", MAPPER.readTree(DOCUMENT)));
    }

    @Test
    void keepsTheStreamsOfTheReleases21AndLater() throws Exception {
        final OpenJdkVex vex = reduced();

        // 1.8 and 17 are not scanned, ELS and the RHEL streams are not releases of the Red Hat build of OpenJDK
        assertThat(vex.streams()).containsOnlyKeys(21, 25);
    }

    @Test
    void readsTheFixedBuildsOldestFirstWithTheirAdvisories() throws Exception {
        final OpenJdkVex.Stream stream = reduced().streams().get(21);

        // the Windows variant (21.0.7.0.6-1) is another product, the RHEL source package is another stream
        assertThat(stream.fixedVersions()).containsExactly("21.0.11.0.10-1", "21.0.13.1.2-1.0");
        assertThat(stream.advisories()).containsExactly("RHSA-2026:1111", "RHSA-2026:900");
        assertThat(stream.states()).containsExactlyInAnyOrder(VexState.FIXED, VexState.AFFECTED, VexState.NOT_AFFECTED);
        assertThat(stream.isSettled()).isFalse();
    }

    @Test
    void aStreamOnlyFixedIsSettled() throws Exception {
        final OpenJdkVex.Stream stream = reduced().streams().get(25);

        assertThat(stream.fixedVersions()).containsExactly("25.0.5.1.2-1.0");
        assertThat(stream.isSettled()).isTrue();
    }

    @Test
    void keepsTheDescriptionAndTheRating() throws Exception {
        final OpenJdkVex vex = reduced();

        assertThat(vex.cve()).isEqualTo("CVE-2026-1000");
        assertThat(vex.metadata().description()).isEqualTo("A flaw in OpenJDK");
        assertThat(vex.metadata().cwes()).containsExactly(400);
        assertThat(vex.metadata().releaseDate()).isNotNull();
        assertThat(vex.metadata().ratings()).singleElement().satisfies(rating -> {
            assertThat(rating.score()).isEqualTo(5.3);
            assertThat(rating.severity()).isEqualTo(Severity.MEDIUM);
            assertThat(rating.method()).isEqualTo(ScoringMethod.CVSS_V31);
            assertThat(rating.vector()).isEqualTo("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L");
            assertThat(rating.source().name()).isEqualTo("RED HAT");
        });
    }

    @Test
    void theReducedDocumentIsMuchSmallerThanTheDocument() throws Exception {
        final String reduced = OpenJdkVex.reduce("CVE-2026-1000", MAPPER.readTree(DOCUMENT)).toString();

        assertThat(reduced).hasSizeLessThan(DOCUMENT.length() / 2).doesNotContain("openjdk-21:java-21");
    }

    @Test
    void aDocumentWithoutAnyStreamIsReducedToItsDescription() throws Exception {
        final JsonNode document = MAPPER.readTree("""
                {"product_tree": {"branches": [{"product": {"product_id": "rhel-9", "product_identification_helper":
                    {"cpe": "cpe:/o:redhat:enterprise_linux:9"}}}]},
                 "vulnerabilities": [{"cve": "CVE-2026-2000", "notes": [{"category": "description", "text": "d"}],
                    "product_status": {"known_affected": ["rhel-9:kernel"]}}]}
                """);

        final OpenJdkVex vex = OpenJdkVex.fromReduced(OpenJdkVex.reduce("CVE-2026-2000", document));

        assertThat(vex.streams()).isEmpty();
        assertThat(vex.metadata().description()).isEqualTo("d");
    }

    @Test
    void theClientCachesTheReducedDocument() throws Exception {
        final int[] gets = { 0 };
        final JsonHttpClient http = new JsonHttpClient() {
            @Override
            public Optional<JsonNode> get(final java.net.URI uri) {
                gets[0]++;
                try {
                    return Optional.of(MAPPER.readTree(DOCUMENT));
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            }

            @Override
            public Optional<String> getText(final java.net.URI uri) {
                throw new UnsupportedOperationException();
            }

            @Override
            public JsonNode post(final java.net.URI uri, final JsonNode body) {
                throw new UnsupportedOperationException();
            }
        };
        final List<String> warnings = new ArrayList<>();
        final ScanLog log = new ScanLog() {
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
        final DiskResponseCache cache = new DiskResponseCache(dir);
        final RedHatSecurityClient client = new RedHatSecurityClient(http, cache, log, Duration.ofHours(24),
                Duration.ofDays(7));

        final OpenJdkVex first = client.fetchOpenJdkVex("CVE-2026-1000").orElseThrow();
        final OpenJdkVex second = client.fetchOpenJdkVex("CVE-2026-1000").orElseThrow();

        assertThat(gets[0]).isEqualTo(1);
        assertThat(second.streams()).isEqualTo(first.streams());
        // what is stored is the reduced document, in its own directory
        final Path file = dir.resolve("openjdk_vex").resolve("CVE-2026-1000.json");
        assertThat(file).exists();
        assertThat(file.toFile().length()).isLessThan(DOCUMENT.length() / 2);
        assertThat(dir.resolve("csaf_vex")).doesNotExist();
        assertThat(warnings).isEmpty();
    }
}
