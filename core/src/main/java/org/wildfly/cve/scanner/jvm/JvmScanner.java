/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.jvm;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.model.Advisory;
import org.wildfly.cve.scanner.model.AffectedComponent;
import org.wildfly.cve.scanner.model.Cvss3;
import org.wildfly.cve.scanner.model.Ecosystem;
import org.wildfly.cve.scanner.model.Owner;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.model.ScoringMethod;
import org.wildfly.cve.scanner.model.SeverityRating;
import org.wildfly.cve.scanner.model.SourceRef;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;
import org.wildfly.cve.scanner.util.Json;

/**
 * Looks the OpenJDK vulnerabilities of a JVM up in the Temurin VDR.
 * <p>
 * Only the community builds are scanned: the vulnerabilities of the VDR are the ones of the OpenJDK source, whatever
 * the vendor of the build, but a Red Hat build backports fixes, so the version of the source tells nothing about it.
 * The Red Hat build is scanned by {@link RedHatJvmScanner}.
 */
public final class JvmScanner {

    /** The value of the {@code wildfly-antenna:detection} property of the vulnerabilities found by this scanner. */
    public static final String DETECTION = "openjdk-vdr";

    private static final String OPENJDK_ADVISORY = "OpenJDK advisory ";

    private final TemurinVdrClient vdr;
    private final ScanLog log;

    /**
     * @param vdr the client of the report
     * @param log receives the progress and the warnings
     */
    public JvmScanner(final TemurinVdrClient vdr, final ScanLog log) {
        this.vdr = vdr;
        this.log = log;
    }

    /**
     * The result of the scan of a JVM.
     *
     * @param jvm the JVM, as a component of the result
     * @param vulnerabilities the vulnerabilities affecting it
     */
    public record Findings(SbomComponent jvm, List<VulnerabilityRecord> vulnerabilities) {
    }

    /**
     * @param spec the JVM
     * @return the vulnerabilities of the JVM, empty after a warning if it cannot be scanned: a JVM that is not scanned
     *         is never reported as free of vulnerabilities
     */
    public Optional<Findings> scan(final JvmSpec spec) {
        if (spec.vendor().redHat()) {
            log.warn("JVM " + spec.display() + " not scanned: the community data does not apply to the Red Hat build of "
                    + "OpenJDK, which backports fixes");
            return Optional.empty();
        }
        final TemurinVdr report;
        try {
            report = vdr.latest();
        } catch (LookupException e) {
            log.warn("JVM " + spec.display() + " not scanned: the Temurin VDR is not available: " + e.getMessage());
            return Optional.empty();
        }
        if (!report.covers(spec.feature())) {
            log.warn("JVM " + spec.display() + " not scanned: the Temurin VDR has no data for release " + spec.feature());
            return Optional.empty();
        }
        final SbomComponent jvm = component(spec);
        final List<VulnerabilityRecord> vulnerabilities = new ArrayList<>();
        for (TemurinVdr.Vulnerability vulnerability : report.affecting(spec.parsed())) {
            vulnerabilities.add(record(vulnerability, jvm, spec));
        }
        log.progress("JVM: " + spec.display() + ", community build, " + vulnerabilities.size() + " vulnerabilities ("
                + report.tag() + ")");
        return Optional.of(new Findings(jvm, vulnerabilities));
    }

    static SbomComponent component(final JvmSpec spec) {
        final String purl = "pkg:generic/" + spec.vendor().id() + "/openjdk@" + spec.version();
        return new SbomComponent(purl, "jvm", spec.vendor().id(), spec.version(), purl, "", Ecosystem.OTHER, "", "",
                Owner.runtime());
    }

    private static VulnerabilityRecord record(final TemurinVdr.Vulnerability vulnerability, final SbomComponent jvm,
            final JvmSpec spec) {
        final VulnerabilityRecord record = new VulnerabilityRecord(vulnerability.id(), SourceRef.nvd(vulnerability.id()));
        final JvmVersion last = vulnerability.lastAffected().get(spec.feature());
        record.describe(vulnerability.description(), "Affects OpenJDK " + spec.feature() + " up to " + last
                + ": the Temurin VDR gives the last affected version, not the fixed one.");
        record.dates(Json.instant(vulnerability.published()), null);
        record.detection(DETECTION);
        for (TemurinVdr.Rating rating : vulnerability.ratings()) {
            if (rating.score() != null) {
                final String vector = rating.vector().isEmpty() ? null : "CVSS:3.1/" + rating.vector();
                record.addRating(new SeverityRating(new SourceRef(rating.source(), rating.url()), rating.score(),
                        Cvss3.severity(rating.score()), vector == null ? ScoringMethod.CVSS_V31
                                : ScoringMethod.fromVector(vector),
                        vector));
            }
            if (rating.url().contains("/advisories/")) {
                record.addAdvisory(new Advisory(OPENJDK_ADVISORY + rating.url().substring(rating.url().lastIndexOf('/') + 1),
                        rating.url()));
            }
        }
        // No fixed version: the report only gives the last affected one
        record.addAffected(new AffectedComponent(jvm.bomRef(), jvm.version()));
        return record;
    }
}
