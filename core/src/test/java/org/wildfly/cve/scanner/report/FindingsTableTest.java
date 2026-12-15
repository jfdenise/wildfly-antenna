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
import org.wildfly.cve.scanner.model.Justification;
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
        // sorted by component, then by severity: the critical one before the one without severity
        assertThat(lines.get(2)).startsWith("io.undertow:undertow-core").contains("CVE-2026-3260", "critical",
                "2.4.5.Final", "in_triage");
        assertThat(lines.get(3)).startsWith("io.undertow:undertow-core").contains("2.4.4.Final", "CVE-2026-17495");
        assertThat(lines.get(0)).contains("FIXED IN");
        assertThat(lines.get(4)).startsWith("moment").contains("2.30.1", "CVE-2026-17495");
        assertThat(lines).containsSubsequence(
                "Total 2 packages affected by 2 known vulnerabilities (1 Critical, 0 High, 0 Medium, 0 Low, 1 Unknown).",
                "1 vulnerability can be fixed.");
        // columns are aligned
        assertThat(lines.get(2).indexOf("2.4.4.Final")).isEqualTo(lines.get(4).indexOf("2.30.1"));
    }

    @Test
    void aZeroImpactVulnerabilityIsCountedAsNoneNotUnknown() {
        final SbomComponent moment = component("b", "", "moment", "2.30.1");
        final VulnerabilityRecord none = new VulnerabilityRecord("CVE-2026-0001", SourceRef.redHat("CVE-2026-0001"))
                .addRating(new SeverityRating(new SourceRef(SourceRef.NVD, ""), 0.0, Severity.NONE,
                        ScoringMethod.CVSS_V3, null))
                .addAffected(new AffectedComponent("b", "2.30.1"));
        final VulnerabilityRecord unknown = new VulnerabilityRecord("CVE-2026-0002", SourceRef.redHat("CVE-2026-0002"))
                .addAffected(new AffectedComponent("b", "2.30.1"));
        final ScanResult result = new ScanResult(10, 0, List.of(none, unknown), List.of(moment));

        final List<String> lines = FindingsTable.lines(result);

        assertThat(lines).anyMatch(l -> l.startsWith("moment") && l.contains("CVE-2026-0001") && l.contains("none"));
        assertThat(lines).contains(
                "Total 1 package affected by 2 known vulnerabilities (0 Critical, 0 High, 0 Medium, 0 Low, 1 None, 1 Unknown).");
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
    void showsAndExplainsTheFindingsNotApplicableToThePlatform() {
        final SbomComponent moment = component("b", "", "moment", "2.30.1");
        final VulnerabilityRecord vulnerability = new VulnerabilityRecord("CVE-2026-17495",
                SourceRef.redHat("CVE-2026-17495"))
                .addAffected(new AffectedComponent("b", "2.30.1"))
                .analysis(new Analysis(AnalysisState.NOT_AFFECTED, Justification.REQUIRES_ENVIRONMENT, "detail"))
                .notApplicable("on Jakarta EE 11, rule security-manager: requires the Security Manager");
        final ScanResult result = new ScanResult(10, 0, List.of(vulnerability), List.of(moment));

        final List<String> lines = FindingsTable.lines(result);

        assertThat(lines.get(0)).endsWith("ANALYSIS");
        assertThat(lines.get(2)).contains("CVE-2026-17495").endsWith("not_affected");
        assertThat(lines).anyMatch(l -> l.startsWith("Not applicable, kept in the report (on Jakarta EE 11, rule "
                + "security-manager: requires the Security Manager): CVE-2026-17495"));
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
        // the width applies to the table, not to the summary below it
        assertThat(narrow.subList(0, 3)).allSatisfy(line -> assertThat(line.length()).isLessThanOrEqualTo(100));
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

        assertThat(lines).hasSize(6);
        assertThat(lines).last().isEqualTo("0 vulnerabilities can be fixed.");
        assertThat(lines).anyMatch(line -> line.startsWith("Total 1 package affected by 1 known vulnerability ("));
    }

    @Test
    void keepsAndHighlightsACopyShadedInAnotherComponent() {
        final SbomComponent top = component("a", "io.undertow", "undertow-core", "2.4.4.Final");
        final SbomComponent shaded = new SbomComponent("a#2", "io.undertow", "undertow-core", "2.4.4.Final", "", "",
                Ecosystem.MAVEN, "", "jboss-client");
        final VulnerabilityRecord vulnerability = new VulnerabilityRecord("CVE-2026-3260",
                SourceRef.redHat("CVE-2026-3260"))
                .addAffected(new AffectedComponent("a", "2.4.4.Final"))
                .addAffected(new AffectedComponent("a#2", "2.4.4.Final"));
        final ScanResult result = new ScanResult(10, 0, List.of(vulnerability), List.of(top, shaded));

        final List<String> lines = FindingsTable.lines(result);

        assertThat(lines.get(0)).contains("SHADED IN");
        // the top level copy first, then the shaded one
        assertThat(lines.get(2)).startsWith("io.undertow:undertow-core").doesNotContain("jboss-client");
        assertThat(lines.get(3)).startsWith("io.undertow:undertow-core").contains("jboss-client", "CVE-2026-3260");
        assertThat(lines.get(2).indexOf("CVE-2026-3260")).isEqualTo(lines.get(3).indexOf("CVE-2026-3260"));
        // the shaded copy is a second row but the same package
        assertThat(lines).anyMatch(line -> line.startsWith("Total 1 package affected by 1 known vulnerability ("));
    }

    @Test
    void hidesTheShadedColumnWhenNothingIsShaded() {
        final SbomComponent moment = component("b", "", "moment", "2.30.1");
        final VulnerabilityRecord vulnerability = new VulnerabilityRecord("CVE-2026-17495",
                SourceRef.redHat("CVE-2026-17495"))
                .addAffected(new AffectedComponent("b", "2.30.1"));
        final ScanResult result = new ScanResult(10, 0, List.of(vulnerability), List.of(moment));

        assertThat(FindingsTable.lines(result).get(0)).doesNotContain("SHADED IN");
    }

    @Test
    void colorsTheStatesWhenAskedTo() {
        final SbomComponent undertow = component("a", "io.undertow", "undertow-core", "2.4.4.Final");
        final VulnerabilityRecord vulnerability = new VulnerabilityRecord("CVE-2026-3260",
                SourceRef.redHat("CVE-2026-3260"))
                .addRating(new SeverityRating(new SourceRef(SourceRef.OSV, ""), 7.5, Severity.HIGH, ScoringMethod.CVSS_V3,
                        null))
                .addAffected(new AffectedComponent("a", "2.4.4.Final", "2.4.5.Final"))
                .analysis(new Analysis(AnalysisState.RESOLVED, null, ""));
        final ScanResult result = new ScanResult(10, 1, List.of(vulnerability), List.of(undertow));

        final List<String> colored = FindingsTable.lines(result, 120, true);
        final List<String> plain = FindingsTable.lines(result, 120, false);

        assertThat(colored.get(0)).contains("\u001b[1mCOMPONENT\u001b[0m");
        assertThat(colored.get(2)).contains("\u001b[31mhigh\u001b[0m").contains("\u001b[32mresolved\u001b[0m");
        assertThat(colored).anyMatch(line -> line.contains("\u001b[31m1 High\u001b[0m"));
        assertThat(colored).anyMatch(line -> line.contains("0 Critical") && !line.contains("\u001b[1;31m0 Critical"));
        // without the escape sequences the output is the plain one, so the columns stay aligned
        assertThat(colored).map(line -> line.replaceAll("\u001b\\[[0-9;]*m", "")).isEqualTo(plain);
        assertThat(plain).noneMatch(line -> line.contains("\u001b"));
    }

    @Test
    void reportsWhenNothingWasFound() {
        final ScanResult result = new ScanResult(3, 0, List.of(), List.of());

        assertThat(FindingsTable.lines(result)).containsExactly("No vulnerability found in 3 components.");
    }

    @Test
    void ordersTheVulnerabilitiesOfAComponentBySeverity() {
        final SbomComponent jackson = component("j", "com.fasterxml.jackson.core", "jackson-databind", "2.15.2");
        final List<VulnerabilityRecord> vulnerabilities = List.of(
                rated("CVE-2024-0001", Severity.LOW), rated("CVE-2024-0002", null),
                rated("CVE-2024-0003", Severity.CRITICAL), rated("CVE-2024-0004", Severity.MEDIUM),
                rated("CVE-2024-0005", Severity.HIGH));
        final ScanResult result = new ScanResult(1, 0, vulnerabilities, List.of(jackson));

        final List<String> lines = FindingsTable.lines(result);

        assertThat(lines.subList(2, 7)).extracting(l -> l.split("\\s+")[2])
                .containsExactly("CVE-2024-0003", "CVE-2024-0005", "CVE-2024-0004", "CVE-2024-0001", "CVE-2024-0002");
    }

    private static VulnerabilityRecord rated(final String id, final Severity severity) {
        final VulnerabilityRecord vulnerability = new VulnerabilityRecord(id, SourceRef.osv(id))
                .addAffected(new AffectedComponent("j", "2.15.2"));
        if (severity != null) {
            vulnerability.addRating(new SeverityRating(new SourceRef(SourceRef.NVD, ""), 5.0, severity,
                    ScoringMethod.CVSS_V3, null));
        }
        return vulnerability;
    }
}
