/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.report;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.wildfly.cve.scanner.engine.ScanResult;
import org.wildfly.cve.scanner.model.Analysis;
import org.wildfly.cve.scanner.model.AnalysisState;
import org.wildfly.cve.scanner.model.AffectedComponent;
import org.wildfly.cve.scanner.model.Ecosystem;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.model.ScoringMethod;
import org.wildfly.cve.scanner.model.Severity;
import org.wildfly.cve.scanner.model.SeverityRating;
import org.wildfly.cve.scanner.model.SourceRef;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;

class FindingsTableTest {

    private static SbomComponent component(final String ref, final String group, final String name,
            final String version) {
        return new SbomComponent(ref, group, name, version, "", "", Ecosystem.MAVEN, "");
    }

    @Test
    void rendersOneRowPerComponentAndVulnerability() {
        final SbomComponent undertow = component("a", "io.undertow", "undertow-core", "2.4.4.Final");
        final SbomComponent moment = component("b", "", "moment", "2.30.1");
        final VulnerabilityRecord first = new VulnerabilityRecord("CVE-2026-3260", SourceRef.redHat("CVE-2026-3260"))
                .addRating(new SeverityRating(new SourceRef(SourceRef.OSV, ""), 7.5, Severity.HIGH, ScoringMethod.CVSS_V3,
                        null))
                .addRating(new SeverityRating(new SourceRef(SourceRef.NVD, ""), 9.8, Severity.CRITICAL,
                        ScoringMethod.CVSS_V3, null))
                .addAffected(new AffectedComponent("a", "2.4.4.Final", "2.4.5.Final"))
                .analysis(new Analysis(AnalysisState.IN_TRIAGE, null, ""));
        final VulnerabilityRecord second = new VulnerabilityRecord("CVE-2026-17495", SourceRef.redHat("CVE-2026-17495"))
                .addAffected(new AffectedComponent("b", "2.30.1"))
                .addAffected(new AffectedComponent("a", "2.4.4.Final"));
        final ScanResult result = new ScanResult(10, 1, List.of(first, second), List.of(undertow, moment));

        final List<String> lines = FindingsTable.lines(result);

        assertThat(lines.get(0)).startsWith("COMPONENT").contains("VERSION", "CVE", "SEVERITY", "ANALYSIS");
        // sorted by component, then by CVE
        assertThat(lines.get(2)).startsWith("io.undertow:undertow-core").contains("2.4.4.Final", "CVE-2026-17495");
        assertThat(lines.get(3)).startsWith("io.undertow:undertow-core").contains("CVE-2026-3260", "critical",
                "2.4.5.Final", "in_triage");
        assertThat(lines.get(0)).contains("FIXED IN");
        assertThat(lines.get(4)).startsWith("moment").contains("2.30.1", "CVE-2026-17495");
        assertThat(lines).last().isEqualTo("2 vulnerabilities affecting 2 of 10 components.");
        // columns are aligned
        assertThat(lines.get(2).indexOf("2.4.4.Final")).isEqualTo(lines.get(4).indexOf("2.30.1"));
    }

    @Test
    void hidesTheAnalysisWhenNoComponentIsCheckedAgainstRedHat() {
        final SbomComponent moment = component("b", "", "moment", "2.30.1");
        final VulnerabilityRecord vulnerability = new VulnerabilityRecord("CVE-2026-17495",
                SourceRef.redHat("CVE-2026-17495"))
                .addAffected(new AffectedComponent("b", "2.30.1"));
        final ScanResult result = new ScanResult(10, 0, List.of(vulnerability), List.of(moment));

        final List<String> lines = FindingsTable.lines(result);

        assertThat(lines.get(0)).startsWith("COMPONENT").endsWith("FIXED IN").doesNotContain("ANALYSIS");
        assertThat(lines.get(2)).startsWith("moment").contains("2.30.1", "CVE-2026-17495");
    }

    @Test
    void shrinksTheLongColumnsToFitTheWidth() {
        final SbomComponent jackson = component("j", "com.fasterxml.jackson.core", "jackson-databind",
                "2.18.11.redhat-00001");
        final VulnerabilityRecord vulnerability = new VulnerabilityRecord("CVE-2026-54512",
                SourceRef.redHat("CVE-2026-54512"))
                .addAffected(new AffectedComponent("j", "2.18.11.redhat-00001", "2.18.11.redhat-00003"))
                .analysis(new Analysis(AnalysisState.RESOLVED, null, ""));
        final ScanResult result = new ScanResult(10, 1, List.of(vulnerability), List.of(jackson));

        final List<String> wide = FindingsTable.lines(result, 200);
        final List<String> narrow = FindingsTable.lines(result, 100);

        assertThat(wide.get(2)).contains("com.fasterxml.jackson.core:jackson-databind", "2.18.11.redhat-00001",
                "2.18.11.redhat-00003");
        assertThat(narrow).allSatisfy(line -> assertThat(line.length()).isLessThanOrEqualTo(100));
        // the artifact, the CVE and the analysis stay readable
        assertThat(narrow.get(2)).contains("jackson-databind", "CVE-2026-54512", "resolved").contains("...");
        assertThat(narrow.get(2)).doesNotContain("com.fasterxml");
        assertThat(narrow.get(0)).contains("COMPONENT", "VERSION", "FIXED IN", "ANALYSIS");
    }

    @Test
    void listsOnceAComponentPresentSeveralTimes() {
        final SbomComponent top = component("a", "io.undertow", "undertow-core", "2.4.4.Final");
        final SbomComponent nested = component("a#2", "io.undertow", "undertow-core", "2.4.4.Final");
        final VulnerabilityRecord vulnerability = new VulnerabilityRecord("CVE-2026-3260",
                SourceRef.redHat("CVE-2026-3260"))
                .addAffected(new AffectedComponent("a", "2.4.4.Final"))
                .addAffected(new AffectedComponent("a#2", "2.4.4.Final"));
        final ScanResult result = new ScanResult(10, 0, List.of(vulnerability), List.of(top, nested));

        final List<String> lines = FindingsTable.lines(result);

        assertThat(lines).hasSize(5);
        assertThat(lines).last().isEqualTo("1 vulnerabilities affecting 1 of 10 components.");
    }

    @Test
    void reportsWhenNothingWasFound() {
        final ScanResult result = new ScanResult(3, 0, List.of(), List.of());

        assertThat(FindingsTable.lines(result)).containsExactly("No vulnerability found in 3 components.");
    }
}
