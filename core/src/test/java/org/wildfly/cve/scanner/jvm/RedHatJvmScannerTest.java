/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.jvm;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.model.AnalysisState;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;
import org.wildfly.cve.scanner.redhat.OpenJdkVex;
import org.wildfly.cve.scanner.redhat.VexMetadata;
import org.wildfly.cve.scanner.redhat.VexState;

class RedHatJvmScannerTest {

    private final List<String> progress = new ArrayList<>();
    private final ScanLog log = new ScanLog() {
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
    };

    private static OpenJdkVex vex(final String cve, final int release, final OpenJdkVex.Stream stream) {
        return new OpenJdkVex(cve, new VexMetadata("summary " + cve, "description " + cve, List.of(), List.of(79), null),
                Map.of(release, stream));
    }

    private static OpenJdkVex.Stream fixed(final String... builds) {
        return new OpenJdkVex.Stream(java.util.EnumSet.of(VexState.FIXED), List.of(builds), new java.util.TreeSet<>());
    }

    private List<String> ids(final String jvm, final OpenJdkVex... documents) {
        final Map<String, OpenJdkVex> byCve = new LinkedHashMap<>();
        for (OpenJdkVex document : documents) {
            byCve.put(document.cve(), document);
        }
        return new RedHatJvmScanner(log).scan(JvmSpec.parse(jvm), byCve).vulnerabilities().stream()
                .map(VulnerabilityRecord::id).toList();
    }

    private static boolean known(final String jvm, final OpenJdkVex... documents) {
        final Map<String, OpenJdkVex> byCve = new LinkedHashMap<>();
        for (OpenJdkVex document : documents) {
            byCve.put(document.cve(), document);
        }
        return RedHatJvmScanner.isKnownBuild(JvmSpec.parse(jvm), byCve);
    }

    @Test
    void aVersionIsKnownWhenADocumentGivesItAsAFixedBuild() {
        final OpenJdkVex first = vex("CVE-2026-1", 21, fixed("21.0.11.0.10-1", "21.0.13.1.2-1.0"));
        final OpenJdkVex second = vex("CVE-2026-2", 21, fixed("21.0.12.1.1-1.0"));

        assertThat(known("redhat:21.0.11.0.10", first, second)).isTrue();
        assertThat(known("redhat:21.0.12.1.1", first, second)).isTrue();
        assertThat(known("redhat:21.0.12.1.1-1.0", first, second)).isTrue();
        assertThat(known("redhat:21.0.13.1.2", first, second)).isTrue();
    }

    @Test
    void theBuildMustBeOneOfTheVersionWhenTheJvmGivesIt() {
        final OpenJdkVex first = vex("CVE-2026-1", 21, fixed("21.0.13.0.9-3.0", "21.0.13.1.2-1.0"));
        final OpenJdkVex second = vex("CVE-2026-2", 21, fixed("21.0.13.0.9-4", "21.0.12.1.1-1.0"));

        assertThat(known("redhat:21.0.13.0.9-3.0", first, second)).isTrue();
        // 3 and 3.0 are the same build
        assertThat(known("redhat:21.0.13.0.9-3", first, second)).isTrue();
        assertThat(known("redhat:21.0.13.0.9-4.0", first, second)).isTrue();
        assertThat(known("redhat:21.0.13.0.9-5", first, second)).isFalse();
        // the build of another version does not count
        assertThat(known("redhat:21.0.13.1.2-3.0", first, second)).isFalse();
        assertThat(known("redhat:21.0.13.1.2-1", first, second)).isTrue();
        // without a build, any build of the version is accepted
        assertThat(known("redhat:21.0.13.0.9", first, second)).isTrue();
    }

    @Test
    void aVersionNoDocumentGivesIsNotKnown() {
        final OpenJdkVex vex = vex("CVE-2026-1", 21, fixed("21.0.11.0.10-1", "21.0.13.1.2-1.0"));

        assertThat(known("redhat:21.0.12.3.4", vex)).isFalse();
        assertThat(known("redhat:21.0.99.0.1", vex)).isFalse();
    }

    @Test
    void aVersionIsKnownWhenNoDocumentGivesABuildOfItsRelease() {
        assertThat(known("redhat:21.0.12.3.4")).isTrue();
        assertThat(known("redhat:21.0.12.3.4", vex("CVE-2026-1", 25, fixed("25.0.5.1.2-1.0")))).isTrue();
    }

    @Test
    void aJvmOlderThanTheFixedBuildIsAffected() {
        final OpenJdkVex vex = vex("CVE-2026-1", 21, fixed("21.0.13.1.2-1.0"));

        assertThat(ids("redhat:21.0.13.0.9", vex)).containsExactly("CVE-2026-1");
        assertThat(ids("redhat:21.0.12.1.2", vex)).containsExactly("CVE-2026-1");
        assertThat(ids("redhat:21.0.7.0.6", vex)).containsExactly("CVE-2026-1");
    }

    @Test
    void theFixedBuildAndLaterOnesAreNotAffected() {
        final OpenJdkVex vex = vex("CVE-2026-1", 21, fixed("21.0.13.1.2-1.0"));

        assertThat(ids("redhat:21.0.13.1.2", vex)).isEmpty();
        assertThat(ids("redhat:21.0.13.1.3", vex)).isEmpty();
        assertThat(ids("redhat:21.0.14.0.9", vex)).isEmpty();
        assertThat(ids("redhat:21.1.0.0.1", vex)).isEmpty();
    }

    @Test
    void theBuildIsComparedWhenTheVersionIsTheFixedOneAndTheJvmGivesIt() {
        final OpenJdkVex vex = vex("CVE-2026-1", 21, fixed("21.0.13.1.2-1.0"));

        assertThat(ids("redhat:21.0.13.1.2-1.0", vex)).isEmpty();
        assertThat(ids("redhat:21.0.13.1.2-1.1", vex)).isEmpty();
        assertThat(ids("redhat:21.0.13.1.2-2", vex)).isEmpty();
        assertThat(ids("redhat:21.0.13.1.2-0.9", vex)).containsExactly("CVE-2026-1");
        // without a build the JVM of the fixed version is considered fixed: the build cannot be told
        assertThat(ids("redhat:21.0.13.1.2", vex)).isEmpty();
    }

    @Test
    void theOldestFixedBuildCounts() {
        // the stream was fixed in 21.0.11.0.10, then again by another CVE fix: the latter is not this one
        final OpenJdkVex vex = vex("CVE-2026-1", 21, fixed("21.0.11.0.10-1", "21.0.13.1.2-1.0"));

        assertThat(ids("redhat:21.0.11.0.10", vex)).isEmpty();
        assertThat(ids("redhat:21.0.12.0.1", vex)).isEmpty();
        assertThat(ids("redhat:21.0.10.0.9", vex)).containsExactly("CVE-2026-1");
    }

    @Test
    void aStreamWithoutFixIsAffectedUnlessRedHatSaysItIsNot() {
        final OpenJdkVex.Stream affected = new OpenJdkVex.Stream(java.util.EnumSet.of(VexState.AFFECTED), List.of(),
                new java.util.TreeSet<>());
        final OpenJdkVex.Stream deferred = new OpenJdkVex.Stream(java.util.EnumSet.of(VexState.FIX_DEFERRED), List.of(),
                new java.util.TreeSet<>());
        final OpenJdkVex.Stream wontFix = new OpenJdkVex.Stream(java.util.EnumSet.of(VexState.WILL_NOT_FIX), List.of(),
                new java.util.TreeSet<>());
        final OpenJdkVex.Stream investigated = new OpenJdkVex.Stream(java.util.EnumSet.of(VexState.UNDER_INVESTIGATION),
                List.of(), new java.util.TreeSet<>());
        final OpenJdkVex.Stream notAffected = new OpenJdkVex.Stream(java.util.EnumSet.of(VexState.NOT_AFFECTED),
                List.of(), new java.util.TreeSet<>());

        assertThat(ids("redhat:25.0.5.1.2", vex("CVE-A", 25, affected), vex("CVE-B", 25, deferred),
                vex("CVE-C", 25, wontFix), vex("CVE-D", 25, investigated), vex("CVE-E", 25, notAffected)))
                .containsExactly("CVE-A", "CVE-B", "CVE-C", "CVE-D");
    }

    @Test
    void aReleaseTheDocumentDoesNotListIsNotAffected() {
        assertThat(ids("redhat:25.0.5.1.2", vex("CVE-2026-1", 21, fixed("21.0.13.1.2-1.0")))).isEmpty();
    }

    @Test
    void aFixedBuildThatIsNotAVersionIsNotReportedClean() {
        assertThat(ids("redhat:21.0.13.1.2", vex("CVE-2026-1", 21, fixed("banana-1")))).containsExactly("CVE-2026-1");
    }

    @Test
    void theFindingsDescribeTheVulnerability() {
        final OpenJdkVex.Stream stream = new OpenJdkVex.Stream(java.util.EnumSet.of(VexState.FIXED),
                List.of("21.0.13.1.2-1.0"), new java.util.TreeSet<>(List.of("RHSA-2026:1111")));
        final Map<String, OpenJdkVex> documents = Map.of("CVE-2026-1", vex("CVE-2026-1", 21, stream));

        final JvmScanner.Findings findings = new RedHatJvmScanner(log).scan(JvmSpec.parse("redhat:21.0.11.0.10"),
                documents);

        assertThat(findings.jvm().purl()).isEqualTo("pkg:generic/redhat/openjdk@21.0.11.0.10");
        assertThat(findings.vulnerabilities()).singleElement().satisfies(record -> {
            assertThat(record.source().name()).isEqualTo("RED HAT");
            assertThat(record.detection()).isEqualTo(RedHatJvmScanner.DETECTION);
            assertThat(record.description()).isEqualTo("summary CVE-2026-1");
            assertThat(record.detail()).isEqualTo("description CVE-2026-1");
            assertThat(record.cwes()).containsExactly(79);
            assertThat(record.advisories()).singleElement().satisfies(advisory -> {
                assertThat(advisory.title()).isEqualTo("RHSA-2026:1111");
                assertThat(advisory.url()).isEqualTo("https://access.redhat.com/errata/RHSA-2026:1111");
            });
            assertThat(record.analysis().state()).isEqualTo(AnalysisState.IN_TRIAGE);
            assertThat(record.affected()).singleElement().satisfies(affected -> {
                assertThat(affected.bomRef()).isEqualTo(findings.jvm().bomRef());
                assertThat(affected.version()).isEqualTo("21.0.11.0.10");
                assertThat(affected.fixedVersion()).isEqualTo("21.0.13.1.2-1.0");
            });
        });
        assertThat(progress).singleElement().asString().contains("redhat:21.0.11.0.10").contains("1 vulnerabilities")
                .contains("1 CVEs of java-21-openjdk");
    }
}
