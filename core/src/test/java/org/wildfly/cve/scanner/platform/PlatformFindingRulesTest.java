/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.platform;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.wildfly.cve.scanner.jvm.JvmSpec;
import org.wildfly.cve.scanner.model.Analysis;
import org.wildfly.cve.scanner.model.AnalysisState;
import org.wildfly.cve.scanner.model.Ecosystem;
import org.wildfly.cve.scanner.model.Justification;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.model.SourceRef;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;

class PlatformFindingRulesTest {

    private static final PlatformFindingRules RULES = PlatformFindingRules.bundled();
    private static final PlatformRules PLATFORMS = PlatformRules.bundled();

    @Test
    void bundledRulesIncludeTheSecurityManager() {
        assertThat(RULES.rules()).containsKey("security-manager");
        assertThat(RULES.rules().get("security-manager").platforms()).containsExactly("11");
    }

    @Test
    void aCuratedVulnerabilityIsMarkedWhateverItsText() {
        final VulnerabilityRecord vulnerability = vulnerability("CVE-2026-15560", "Remote class loading in the ORB");
        assertThat(RULES.rules().get("security-manager").ids()).contains("CVE-2026-15560");
        assertThat(RULES.apply(List.of(vulnerability), ee11())).containsExactly("CVE-2026-15560");
        assertThat(vulnerability.notApplicable()).contains("security-manager");
    }

    @Test
    void aCuratedVulnerabilityIsNotApplicableOnEe11ButKept() {
        final VulnerabilityRecord vulnerability = vulnerability("CVE-2026-147584", "jboss-vfs path permission");
        final List<VulnerabilityRecord> all = List.of(vulnerability);

        final List<String> marked = RULES.apply(all, ee11());

        assertThat(marked).containsExactly("CVE-2026-147584");
        assertThat(all).hasSize(1);
        assertThat(vulnerability.analysis().state()).isEqualTo(AnalysisState.NOT_AFFECTED);
        assertThat(vulnerability.analysis().justification()).isEqualTo(Justification.REQUIRES_ENVIRONMENT);
        assertThat(vulnerability.analysis().detail()).contains("Jakarta EE 11", "security-manager");
        assertThat(vulnerability.notApplicable()).contains("Jakarta EE 11", "security-manager");
        assertThat(vulnerability.notApplicableRule()).isEqualTo("security-manager");
    }

    @Test
    void theTextOfADescriptionIsNotMatched() {
        final VulnerabilityRecord vulnerability = vulnerability("CVE-2020-9484",
                "the default unless a SecurityManager is used, with -secmgr");
        assertThat(RULES.apply(List.of(vulnerability), ee11())).isEmpty();
        assertThat(vulnerability.analysis()).isNull();
        assertThat(vulnerability.notApplicable()).isNull();
    }

    @Test
    void aCuratedVulnerabilityStillAppliesToEe10() {
        final VulnerabilityRecord vulnerability = vulnerability("CVE-2026-15560", "ORB");
        assertThat(RULES.apply(List.of(vulnerability), ee10())).isEmpty();
        assertThat(vulnerability.analysis()).isNull();
        assertThat(vulnerability.notApplicable()).isNull();
    }

    @Test
    void nothingIsMarkedWhenThePlatformIsUnknown() {
        final VulnerabilityRecord vulnerability = vulnerability("CVE-2026-15560", "ORB");
        final PlatformDetection unknown = PlatformDetection.detect(List.of(), PLATFORMS);
        assertThat(RULES.apply(List.of(vulnerability), unknown)).isEmpty();
        assertThat(vulnerability.analysis()).isNull();
    }

    @Test
    void anExistingAnalysisKeepsItsStateAndSaysTheRuleToo() {
        final Analysis existing = new Analysis(AnalysisState.IN_TRIAGE, null, "Red Hat: known_affected");
        final VulnerabilityRecord vulnerability = vulnerability("CVE-2026-15560", "ORB").analysis(existing);

        assertThat(RULES.apply(List.of(vulnerability), ee11())).containsExactly("CVE-2026-15560");

        assertThat(vulnerability.analysis().state()).isEqualTo(AnalysisState.IN_TRIAGE);
        assertThat(vulnerability.analysis().detail()).startsWith("Red Hat: known_affected | Does not apply on "
                + "Jakarta EE 11, rule security-manager");
        assertThat(vulnerability.notApplicable()).contains("security-manager");
    }

    @Test
    void anExistingAnalysisWithoutDetailGetsTheRuleAsDetail() {
        final VulnerabilityRecord vulnerability = vulnerability("CVE-2026-15560", "ORB")
                .analysis(new Analysis(AnalysisState.RESOLVED, Justification.CODE_NOT_REACHABLE, ""));

        RULES.apply(List.of(vulnerability), ee11());

        assertThat(vulnerability.analysis().state()).isEqualTo(AnalysisState.RESOLVED);
        assertThat(vulnerability.analysis().justification()).isEqualTo(Justification.CODE_NOT_REACHABLE);
        assertThat(vulnerability.analysis().detail()).startsWith("Does not apply on Jakarta EE 11");
    }

    @Test
    void everyCuratedSecurityManagerVulnerabilityIsMarkedOnEe11() {
        final List<VulnerabilityRecord> all = List.of(vulnerability("CVE-2026-15560", "ORB"),
                vulnerability("CVE-2026-147584", "jboss-vfs"),
                vulnerability("CVE-2020-9484", "Tomcat, the default unless a SecurityManager is used"));

        assertThat(RULES.apply(all, ee11())).containsExactly("CVE-2026-15560", "CVE-2026-147584");
    }

    @Test
    void aCuratedVulnerabilityIsNotApplicableOnJava24AndLater() {
        final VulnerabilityRecord vulnerability = vulnerability("CVE-2026-147584", "jboss-vfs path permission");

        final List<String> marked = RULES.apply(List.of(vulnerability), ee10(), jvm("temurin:25.0.1"));

        assertThat(marked).containsExactly("CVE-2026-147584");
        assertThat(vulnerability.analysis().state()).isEqualTo(AnalysisState.NOT_AFFECTED);
        assertThat(vulnerability.analysis().detail()).contains("on Java 25", "rule security-manager", "JEP 486")
                .doesNotContain("Jakarta EE");
        assertThat(vulnerability.notApplicable()).contains("on Java 25", "JEP 486");
    }

    @Test
    void aCuratedVulnerabilityStillAppliesOnJava21AndEe10() {
        final VulnerabilityRecord vulnerability = vulnerability("CVE-2026-147584", "jboss-vfs path permission");
        assertThat(RULES.apply(List.of(vulnerability), ee10(), jvm("temurin:21.0.7"))).isEmpty();
        assertThat(vulnerability.analysis()).isNull();
    }

    @Test
    void theJavaConditionHoldsWhateverThePlatform() {
        final PlatformDetection unknown = PlatformDetection.detect(List.of(), PLATFORMS);
        final VulnerabilityRecord vulnerability = vulnerability("CVE-2026-147584", "jboss-vfs path permission");
        assertThat(RULES.apply(List.of(vulnerability), unknown, jvm("openjdk:24"))).containsExactly("CVE-2026-147584");
    }

    @Test
    void theReasonSaysBothTheJavaReleaseAndThePlatform() {
        final VulnerabilityRecord vulnerability = vulnerability("CVE-2026-147584", "jboss-vfs path permission");
        RULES.apply(List.of(vulnerability), ee11(), jvm("temurin:24.0.1"));
        assertThat(vulnerability.notApplicable()).contains("on Jakarta EE 11", "on Java 24", " and ");
    }

    @Test
    void theJavaConditionNeedsAJvm() {
        final VulnerabilityRecord vulnerability = vulnerability("CVE-2026-147584", "jboss-vfs path permission");
        assertThat(RULES.apply(List.of(vulnerability), ee10(), null)).isEmpty();
    }

    @Test
    void aRuleCanHaveOnlyAJavaCondition() {
        final PlatformFindingRules rules = PlatformFindingRules.parse("rule.j.min-java=21\nrule.j.java-reason=gone\n"
                + "rule.j.ids=CVE-5", "t");
        final VulnerabilityRecord vulnerability = vulnerability("CVE-5", "x");
        assertThat(rules.apply(List.of(vulnerability), ee10(), jvm("temurin:17.0.16"))).isEmpty();
        assertThat(rules.apply(List.of(vulnerability), ee10(), jvm("temurin:21.0.7"))).containsExactly("CVE-5");
    }

    @Test
    void aRuleCanListSeveralPlatformsAndIds() {
        final PlatformFindingRules rules = PlatformFindingRules.parse(
                "rule.curated.platforms=10, 11\nrule.curated.reason=curated\nrule.curated.ids=CVE-7, CVE-8", "t");
        final VulnerabilityRecord curated = vulnerability("CVE-8", "Nothing special");
        final VulnerabilityRecord other = vulnerability("CVE-9", "Nothing special");
        assertThat(rules.apply(List.of(curated, other), ee10())).containsExactly("CVE-8");
    }

    @Test
    void invalidRulesAreRejected() {
        assertThatThrownBy(() -> PlatformFindingRules.parse("rule.a.reason=x\nrule.a.ids=CVE-1", "t"))
                .hasMessageContaining("no platforms nor min-java");
        assertThatThrownBy(() -> PlatformFindingRules
                .parse("rule.a.min-java=24\nrule.a.java-reason=x\nrule.a.ids=CVE-1\nrule.a.platforms=11", "t"))
                .hasMessageContaining("no reason");
        assertThatThrownBy(() -> PlatformFindingRules.parse("rule.a.min-java=24\nrule.a.ids=CVE-1", "t"))
                .hasMessageContaining("no java-reason");
        assertThatThrownBy(() -> PlatformFindingRules
                .parse("rule.a.min-java=x\nrule.a.java-reason=y\nrule.a.ids=CVE-1", "t"))
                .hasMessageContaining("invalid min-java");
        assertThatThrownBy(() -> PlatformFindingRules.parse("rule.a.platforms=11\nrule.a.ids=CVE-1", "t"))
                .hasMessageContaining("no reason");
        assertThatThrownBy(() -> PlatformFindingRules.parse("rule.a.platforms=11\nrule.a.reason=x", "t"))
                .hasMessageContaining("no ids");
        assertThatThrownBy(() -> PlatformFindingRules.parse("rule.a.platforms=11\nrule.a.reason=x\nrule.a.text=y", "t"))
                .hasMessageContaining("unexpected key");
    }

    private static JvmSpec jvm(final String value) {
        return JvmSpec.parse(value);
    }

    private static VulnerabilityRecord vulnerability(final String id, final String description) {
        return new VulnerabilityRecord(id, SourceRef.osv(id)).describe(description, null);
    }

    private static PlatformDetection ee11() {
        return PlatformDetection.detect(components("jakarta.servlet:jakarta.servlet-api:6.1.0",
                "jakarta.persistence:jakarta.persistence-api:3.2.0"), PLATFORMS);
    }

    private static PlatformDetection ee10() {
        return PlatformDetection.detect(components("jakarta.servlet:jakarta.servlet-api:6.0.0",
                "jakarta.persistence:jakarta.persistence-api:3.1.0"), PLATFORMS);
    }

    private static List<SbomComponent> components(final String... gavs) {
        final List<SbomComponent> components = new ArrayList<>();
        for (String gav : gavs) {
            final String[] parts = gav.split(":");
            components.add(new SbomComponent(gav, parts[0], parts[1], parts[2],
                    "pkg:maven/" + parts[0] + "/" + parts[1] + "@" + parts[2], "", Ecosystem.MAVEN, ""));
        }
        return components;
    }
}
