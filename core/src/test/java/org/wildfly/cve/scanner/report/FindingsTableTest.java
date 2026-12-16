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
import org.wildfly.cve.scanner.model.Owner;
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
        assertThat(lines).contains("CVE-2026-17495: not applicable, on Jakarta EE 11, rule security-manager: "
                + "requires the Security Manager");
    }

    @Test
    void theAnalysisNamesTheRuleAfterTheStateOfAnAnalysisThatSaysSomethingElse() {
        final SbomComponent vfs = component("v", "org.jboss", "jboss-vfs", "3.3.2.Final");
        final VulnerabilityRecord vulnerability = new VulnerabilityRecord("CVE-2026-147584",
                SourceRef.redHat("CVE-2026-147584"))
                .addAffected(new AffectedComponent("v", "3.3.2.Final"))
                .analysis(new Analysis(AnalysisState.IN_TRIAGE, null, "VEX detail"))
                .notApplicable("on Java 25, rule security-manager: requires the Security Manager")
                .notApplicableRule("security-manager");
        final ScanResult result = new ScanResult(10, 0, List.of(vulnerability), List.of(vfs));

        final List<String> lines = FindingsTable.lines(result);

        assertThat(lines.get(2)).contains("CVE-2026-147584")
                .endsWith("in_triage,not_applicable(security-manager)");
    }

    @Test
    void listsTheVulnerabilitiesNotApplicableByReason() {
        final SbomComponent vfs = component("v", "org.jboss", "jboss-vfs", "3.3.2.Final");
        final String reason = "on Java 25, rule security-manager: requires the Security Manager";
        final VulnerabilityRecord second = new VulnerabilityRecord("CVE-2026-2", SourceRef.redHat("CVE-2026-2"))
                .addAffected(new AffectedComponent("v", "3.3.2.Final")).notApplicable(reason);
        final VulnerabilityRecord first = new VulnerabilityRecord("CVE-2026-1", SourceRef.redHat("CVE-2026-1"))
                .addAffected(new AffectedComponent("v", "3.3.2.Final")).notApplicable(reason);
        final VulnerabilityRecord other = new VulnerabilityRecord("CVE-2026-3", SourceRef.redHat("CVE-2026-3"))
                .addAffected(new AffectedComponent("v", "3.3.2.Final")).notApplicable("on Jakarta EE 11, rule x: y");
        final ScanResult result = new ScanResult(10, 0, List.of(second, first, other), List.of(vfs));

        final List<String> lines = FindingsTable.lines(result);

        assertThat(lines).contains("CVE-2026-1, CVE-2026-2: not applicable, " + reason,
                "CVE-2026-3: not applicable, on Jakarta EE 11, rule x: y");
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

    private static SbomComponent owned(final String ref, final String group, final String name, final String version,
            final String shadedIn, final Owner owner) {
        return new SbomComponent(ref, group, name, version, "", "", Ecosystem.MAVEN, "", shadedIn, owner);
    }

    private static VulnerabilityRecord vulnerability(final String id, final String ref, final String version,
            final String fixed) {
        return new VulnerabilityRecord(id, SourceRef.redHat(id))
                .addRating(new SeverityRating(new SourceRef(SourceRef.OSV, ""), 7.5, Severity.HIGH, ScoringMethod.CVSS_V3,
                        null))
                .addAffected(new AffectedComponent(ref, version, fixed));
    }

    @Test
    void addsAnOwnerColumnWhenTheSbomHasAnApplication() {
        final Owner server = Owner.server("WildFly 41.0.1.Final");
        final Owner application = Owner.application("org.acme:shop");
        final SbomComponent undertow = owned("u", "io.undertow", "undertow-core", "2.4.3.Final", "", server);
        final SbomComponent text = owned("t", "org.apache.commons", "commons-text", "1.9", "org.acme:shop", application);
        final ScanResult result = new ScanResult(10, 0,
                List.of(vulnerability("CVE-1", "u", "2.4.3.Final", null),
                        vulnerability("CVE-2", "t", "1.9", "1.10.0")),
                List.of(undertow, text), null, List.of(undertow, text));

        final List<String> lines = FindingsTable.lines(result);

        // A single table, the application first: it is the part the user can act on
        assertThat(lines.get(0)).startsWith("COMPONENT").contains("SHADED IN", "OWNER", "CVE");
        assertThat(lines.get(2)).startsWith("org.apache.commons:commons-text").contains("application", "CVE-2");
        assertThat(lines.get(3)).startsWith("io.undertow:undertow-core").contains("server", "CVE-1");
        // The deployment the library is shaded in is still shown
        assertThat(lines.get(2)).contains("org.acme:shop");
        assertThat(lines.get(2).indexOf("application")).isEqualTo(lines.get(3).indexOf("server"));
        // A line by owner follows the summary, with how its findings are fixed
        assertThat(lines).contains(
                "Application (org.acme:shop): 1 package, 1 vulnerability, 1 with a fixed version; fixed by upgrading "
                        + "these dependencies in the application.",
                "Server (WildFly 41.0.1.Final): 1 package, 1 vulnerability, 0 with a fixed version; fixed by updating "
                        + "the server.");
    }

    @Test
    void theSameComponentOfTwoOwnersIsTwoFindings() {
        final SbomComponent inServer = owned("g", "com.google.guava", "guava", "33.0.0-jre", "",
                Owner.server("WildFly 41.0.1.Final"));
        final SbomComponent inApplication = owned("g#2", "com.google.guava", "guava", "33.0.0-jre", "",
                Owner.application("org.acme:shop"));
        final VulnerabilityRecord vulnerability = vulnerability("CVE-1", "g", "33.0.0-jre", "33.7.2")
                .addAffected(new AffectedComponent("g#2", "33.0.0-jre", "33.7.2"));
        final ScanResult result = new ScanResult(10, 0, List.of(vulnerability), List.of(inServer, inApplication), null,
                List.of(inServer, inApplication));

        assertThat(FindingsTable.lines(result).stream().filter(l -> l.startsWith("com.google.guava:guava"))).hasSize(2);
    }

    @Test
    void hasNoOwnerColumnForAServer() {
        final Owner server = Owner.server("WildFly 41.0.1.Final");
        final SbomComponent undertow = owned("u", "io.undertow", "undertow-core", "2.4.3.Final", "", server);
        final ScanResult result = new ScanResult(10, 0, List.of(vulnerability("CVE-1", "u", "2.4.3.Final", null)),
                List.of(undertow), null, List.of(undertow));

        final List<String> lines = FindingsTable.lines(result);

        assertThat(lines.get(0)).startsWith("COMPONENT").doesNotContain("OWNER");
        assertThat(lines).noneMatch(l -> l.startsWith("Server (") || l.startsWith("Application ("));
    }

    @Test
    void theShadedInColumnKeepsTheEndOfTheName() {
        final Owner server = Owner.server("WildFly 41.0.1.Final");
        final SbomComponent top = owned("u", "io.undertow", "undertow-core", "2.4.3.Final", "", server);
        final SbomComponent shaded = owned("u#2", "io.undertow", "undertow-core", "2.4.3.Final",
                "org.wildfly.quickstarts:kitchensink-client-with-a-long-name", server);
        final ScanResult result = new ScanResult(10, 0, List.of(vulnerability("CVE-1", "u", "2.4.3.Final", null)
                .addAffected(new AffectedComponent("u#2", "2.4.3.Final"))), List.of(top, shaded), null,
                List.of(top, shaded));

        final List<String> lines = FindingsTable.lines(result, 90);

        assertThat(lines.get(0)).contains("SHADED IN");
        // The end of the name is kept, with the ellipsis at the beginning
        assertThat(lines).anyMatch(l -> l.matches(".* \\.\\.\\.[^ ]*-with-a-long-name .*"));
        assertThat(lines).noneMatch(l -> l.contains("org.wildfly.quickstarts:kitc..."));
    }
}
