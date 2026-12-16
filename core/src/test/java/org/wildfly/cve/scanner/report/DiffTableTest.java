/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.report;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.wildfly.cve.scanner.diff.VulnerabilityDiff;
import org.wildfly.cve.scanner.engine.ScanResult;
import org.wildfly.cve.scanner.model.AffectedComponent;
import org.wildfly.cve.scanner.model.Ecosystem;
import org.wildfly.cve.scanner.model.Owner;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.model.Severity;
import org.wildfly.cve.scanner.model.SeverityRating;
import org.wildfly.cve.scanner.model.SourceRef;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;

class DiffTableTest {

    private static SbomComponent component(final String ref, final String group, final String name,
            final String version) {
        return new SbomComponent(ref, group, name, version, "", "", Ecosystem.MAVEN, "");
    }

    private static VulnerabilityRecord vuln(final String id, final String ref, final String version,
            final String fixedVersion, final Severity severity) {
        final VulnerabilityRecord v = new VulnerabilityRecord(id, SourceRef.osv(id));
        if (severity != null) {
            v.addRating(new SeverityRating(new SourceRef(SourceRef.NVD, ""), 7.5, severity, null, null));
        }
        v.addAffected(new AffectedComponent(ref, version, fixedVersion));
        return v;
    }

    @Test
    void rendersDiffTableWithHeadersAndSummary() {
        final SbomComponent jacksonA = component("j1", "com.fasterxml.jackson.core", "jackson-databind", "2.15.2");
        final SbomComponent undertowA = component("u1", "io.undertow", "undertow-core", "2.3.10.Final");
        final SbomComponent sshdA = component("s1", "org.apache.sshd", "sshd-core", "2.10.0");

        final VulnerabilityRecord cve1 = vuln("CVE-2024-8888", "j1", "2.15.2", "2.16.0", Severity.CRITICAL);
        final VulnerabilityRecord cve2A = vuln("CVE-2024-1111", "u1", "2.3.10.Final", null, Severity.MEDIUM);

        final ScanResult baseline = new ScanResult(3, 0, List.of(cve1, cve2A), List.of(jacksonA, undertowA), null,
                List.of(jacksonA, undertowA, sshdA));

        final SbomComponent jacksonB = component("j2", "com.fasterxml.jackson.core", "jackson-databind", "2.17.0");
        final SbomComponent undertowB = component("u2", "io.undertow", "undertow-core", "2.3.13.Final");
        final SbomComponent sshdB = component("s2", "org.apache.sshd", "sshd-core", "2.12.0");

        final VulnerabilityRecord cve2B = vuln("CVE-2024-1111", "u2", "2.3.13.Final", null, Severity.MEDIUM);
        final VulnerabilityRecord cve3 = vuln("CVE-2024-2222", "s2", "2.12.0", null, Severity.LOW);

        final ScanResult target = new ScanResult(3, 0, List.of(cve2B, cve3), List.of(undertowB, sshdB), null,
                List.of(jacksonB, undertowB, sshdB));

        final VulnerabilityDiff diff = VulnerabilityDiff.between(baseline, target);
        final List<String> lines = DiffTable.lines(diff);

        assertThat(lines.get(0)).startsWith("STATUS").contains("COMPONENT", "BASELINE", "TARGET", "CVE", "SEVERITY",
                "FIXED IN");

        // Row 1: fixed jackson
        assertThat(lines.get(2)).startsWith("fixed").contains("com.fasterxml.jackson.core:jackson-databind", "2.15.2",
                "2.17.0", "CVE-2024-8888", "critical", "2.16.0");

        // Row 2: introduced sshd
        assertThat(lines.get(3)).startsWith("introduced").contains("org.apache.sshd:sshd-core", "2.10.0", "2.12.0",
                "CVE-2024-2222", "low");

        // Row 3: unresolved undertow
        assertThat(lines.get(4)).startsWith("unresolved").contains("io.undertow:undertow-core", "2.3.10.Final",
                "2.3.13.Final", "CVE-2024-1111", "medium");

        // Summary
        assertThat(lines).contains("Diff summary: 1 fixed (1 Critical), 1 introduced (1 Low), 1 unresolved (1 Medium).");
    }

    @Test
    void emptyDiffShowsNoDifferenceMessage() {
        final ScanResult baseline = new ScanResult(10, 0, List.of(), List.of());
        final ScanResult target = new ScanResult(10, 0, List.of(), List.of());

        final VulnerabilityDiff diff = VulnerabilityDiff.between(baseline, target);
        final List<String> lines = DiffTable.lines(diff);

        assertThat(lines).containsExactly("No vulnerability difference found.");
    }

    @Test
    void explainsComponentsWithoutStreamInTheManifest() {
        final SbomComponent shaded = new SbomComponent("s1", "org.apache.commons", "commons-lang3", "3.12.0", "", "",
                Ecosystem.MAVEN, "", "org.example:uber");
        final VulnerabilityRecord cve = vuln("CVE-2024-0001", "s1", "3.12.0", "3.18.0", Severity.HIGH);
        final ScanResult sbom = new ScanResult(1, 0, List.of(cve), List.of(shaded), null, List.of(shaded));
        final ScanResult manifest = new ScanResult(0, 0, List.of(), List.of(), null, List.of());

        final List<String> lines = DiffTable.lines(VulnerabilityDiff.between(manifest, sbom, true, false));

        assertThat(lines.get(2)).startsWith("introduced").contains("not in manifest", "3.12.0", "org.example:uber");
        assertThat(lines).anyMatch(l -> l.contains("the manifests have no stream for this artifact"));
        assertThat(DiffTable.lines(VulnerabilityDiff.between(manifest, sbom))).noneMatch(l -> l.contains("not in manifest"));
    }

    @Test
    void anApplicationHasAnOwnerColumnAndIsNotManagedByTheManifest() {
        final SbomComponent text = component("t", "org.apache.commons", "commons-text", "1.9")
                .withOwner(Owner.application("org.acme:shop"));
        final VulnerabilityRecord cve = vuln("CVE-2022-42889", "t", "1.9", "1.10.0", Severity.CRITICAL);
        final ScanResult sbom = new ScanResult(1, 0, List.of(cve), List.of(text), null, List.of(text));
        final ScanResult manifest = new ScanResult(0, 0, List.of(), List.of(), null, List.of());

        final List<String> lines = DiffTable.lines(VulnerabilityDiff.between(sbom, manifest, false, true));

        assertThat(lines.get(0)).contains("OWNER");
        assertThat(lines.get(2)).startsWith("unresolved").contains("application", "not managed", "CVE-2022-42889");
        assertThat(lines).anyMatch(l -> l.contains("fixed by upgrading it in the application"));
        assertThat(lines).anyMatch(l -> l.startsWith("Diff summary: 0 fixed"));
    }

    @Test
    void hasNoOwnerColumnWithoutAnApplication() {
        final SbomComponent undertow = component("u", "io.undertow", "undertow-core", "2.3.10.Final")
                .withOwner(Owner.server("WildFly 41"));
        final VulnerabilityRecord cve = vuln("CVE-2024-1111", "u", "2.3.10.Final", null, Severity.MEDIUM);
        final ScanResult sbom = new ScanResult(1, 0, List.of(cve), List.of(undertow), null, List.of(undertow));
        final ScanResult target = new ScanResult(0, 0, List.of(), List.of(), null, List.of());

        assertThat(DiffTable.lines(VulnerabilityDiff.between(sbom, target)).get(0)).doesNotContain("OWNER");
    }

    @Test
    void hasAnOwnerColumnWhenASideHasAnApplicationEvenIfNoApplicationFindingIsInTheDiff() {
        final SbomComponent undertow = component("u", "io.undertow", "undertow-core", "2.3.10.Final")
                .withOwner(Owner.server("WildFly 41"));
        final SbomComponent clean = component("c", "org.apache.commons", "commons-text", "1.10.0")
                .withOwner(Owner.application("org.acme:shop"));
        final VulnerabilityRecord cve = vuln("CVE-2024-1111", "u", "2.3.10.Final", null, Severity.MEDIUM);
        final ScanResult sbom = new ScanResult(2, 0, List.of(cve), List.of(undertow), null,
                List.of(undertow, clean));
        final ScanResult target = new ScanResult(0, 0, List.of(), List.of(), null, List.of());

        final List<String> lines = DiffTable.lines(VulnerabilityDiff.between(sbom, target));

        assertThat(lines.get(0)).contains("OWNER");
        assertThat(lines.get(2)).contains("server");
    }

    @Test
    void theShadedInColumnKeepsTheEndOfTheName() {
        final SbomComponent shaded = new SbomComponent("s1", "org.apache.commons", "commons-lang3", "3.12.0", "", "",
                Ecosystem.MAVEN, "", "org.wildfly.quickstarts:kitchensink-with-a-very-long-name");
        final VulnerabilityRecord cve = vuln("CVE-2024-0001", "s1", "3.12.0", "3.18.0", Severity.HIGH);
        final ScanResult sbom = new ScanResult(1, 0, List.of(cve), List.of(shaded), null, List.of(shaded));
        final ScanResult target = new ScanResult(0, 0, List.of(), List.of(), null, List.of());

        final List<String> lines = DiffTable.lines(VulnerabilityDiff.between(sbom, target), 90);

        assertThat(lines.get(2)).contains("...");
        assertThat(lines.get(2)).contains("...y-long-name").doesNotContain("org.wildfly");
    }
}
