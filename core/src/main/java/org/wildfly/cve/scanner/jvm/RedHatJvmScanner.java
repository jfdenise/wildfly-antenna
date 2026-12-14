/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.jvm;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.model.Advisory;
import org.wildfly.cve.scanner.model.AffectedComponent;
import org.wildfly.cve.scanner.model.Analysis;
import org.wildfly.cve.scanner.model.AnalysisState;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.model.SourceRef;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;
import org.wildfly.cve.scanner.model.VulnerabilityReference;
import org.wildfly.cve.scanner.redhat.OpenJdkVex;
import org.wildfly.cve.scanner.redhat.VexMetadata;
import org.wildfly.cve.scanner.redhat.VexState;
import org.wildfly.cve.scanner.util.Versions;

/**
 * Assesses the Red Hat build of OpenJDK against the Red Hat VEX documents of the CVEs of its package.
 * <p>
 * Red Hat backports fixes, so the version of the OpenJDK source tells nothing about a build, and the community data
 * (the Temurin VDR) cannot be used. The VEX document of a CVE gives, for the stream {@code cpe:/a:redhat:openjdk:<n>},
 * the build fixing it, for example {@code 21.0.13.1.2-1.0}. The JVM is given by the same version,
 * {@code redhat:21.0.13.1.2}, optionally with the build, {@code redhat:21.0.13.1.2-1.0}, and the two are compared:
 * <ul>
 * <li>a fixed build is given: the JVM is affected if it is older. The five numbers of the version are compared, then
 * the build if the JVM has one and the versions are the same;</li>
 * <li>no fixed build is given and Red Hat does not say that the stream is fixed or not affected (it is affected, will
 * not be fixed, is deferred or investigated): the JVM is affected;</li>
 * <li>the stream is not listed, or is only fixed or not affected: the JVM is not affected.</li>
 * </ul>
 * The oldest fixed build is the one that counts: the builds are linear, the fix is in every later one. Red Hat also
 * lists as affected some packages of a stream that has a fixed build (the portable builds), these are not used.
 */
public final class RedHatJvmScanner {

    /** The value of the {@code wildfly-antenna:detection} property of the vulnerabilities found by this scanner. */
    public static final String DETECTION = "redhat-vex";

    private static final Pattern BUILD = Pattern.compile("-(\\d+(?:\\.\\d+)*)$");

    private final ScanLog log;

    /**
     * @param log receives the progress
     */
    public RedHatJvmScanner(final ScanLog log) {
        this.log = log;
    }

    /**
     * Tells whether the JVM is one of the builds the documents give as fixing a vulnerability of its release, such as
     * {@code 21.0.13.1.2-1.0}. These builds are the updates of the Red Hat build of OpenJDK, so a version that is none
     * of them was most likely never released. The list is not exact, an update fixing no vulnerability is not in it.
     * <p>
     * The five numbers must be one of a build. When the JVM gives its build, {@code redhat:21.0.13.1.2-1.0}, it must
     * be one of the builds of these numbers, {@code 1} and {@code 1.0} being the same; without a build, any build of the
     * numbers is accepted.
     *
     * @param spec the Red Hat build of OpenJDK
     * @param documents the VEX documents of the CVEs of the package of the release, by CVE
     * @return {@code true} if the JVM is one of them, or if the documents give no build of the release
     */
    public static boolean isKnownBuild(final JvmSpec spec, final Map<String, OpenJdkVex> documents) {
        final Optional<String> jvmBuild = build(spec.version());
        boolean any = false;
        for (OpenJdkVex vex : documents.values()) {
            final OpenJdkVex.Stream stream = vex.streams().get(spec.feature());
            if (stream == null) {
                continue;
            }
            for (String fixed : stream.fixedVersions()) {
                final int dash = fixed.indexOf('-');
                final Optional<JvmVersion> version = JvmVersion.parse(dash < 0 ? fixed : fixed.substring(0, dash));
                if (version.isEmpty()) {
                    continue;
                }
                any = true;
                if (version.get().equals(spec.parsed()) && (jvmBuild.isEmpty() || dash >= 0
                        && Versions.compare(jvmBuild.get(), fixed.substring(dash + 1)) == 0)) {
                    return true;
                }
            }
        }
        return !any;
    }

    /**
     * @param spec the Red Hat build of OpenJDK, valid, see {@link JvmSpec#redHatProblem()}
     * @param documents the VEX documents of the CVEs of the package of the release, by CVE
     * @return the vulnerabilities of the JVM, in the order of the CVEs
     */
    public JvmScanner.Findings scan(final JvmSpec spec, final Map<String, OpenJdkVex> documents) {
        final SbomComponent jvm = JvmScanner.component(spec);
        final List<VulnerabilityRecord> vulnerabilities = new ArrayList<>();
        for (OpenJdkVex vex : documents.values()) {
            final OpenJdkVex.Stream stream = vex.streams().get(spec.feature());
            if (stream == null) {
                continue;
            }
            final Optional<Assessment> assessment = assess(spec, stream);
            if (assessment.isPresent()) {
                vulnerabilities.add(record(vex, stream, assessment.get(), jvm));
            }
        }
        log.progress("JVM: " + spec.display() + ", Red Hat build, " + vulnerabilities.size() + " vulnerabilities ("
                + documents.size() + " CVEs of java-" + spec.feature() + "-openjdk)");
        return new JvmScanner.Findings(jvm, vulnerabilities);
    }

    /**
     * @param fixed the build fixing the vulnerability, {@code null} if Red Hat gives none
     * @param detail what Red Hat says
     */
    private record Assessment(String fixed, String detail) {
    }

    private static Optional<Assessment> assess(final JvmSpec spec, final OpenJdkVex.Stream stream) {
        if (stream.fixedVersions().isEmpty()) {
            if (stream.isSettled()) {
                return Optional.empty();
            }
            final String states = String.join(", ",
                    stream.states().stream().map(VexState::label).sorted().toList());
            return Optional.of(new Assessment(null, "Red Hat VEX state: " + states));
        }
        final String fixed = stream.fixedVersions().get(0);
        if (!isOlder(spec, fixed)) {
            return Optional.empty();
        }
        return Optional.of(new Assessment(fixed, "Red Hat VEX: fixed in the Red Hat build of OpenJDK " + fixed
                + ", the JVM is " + spec.version()));
    }

    /** Tells whether the JVM is older than a fixed build such as {@code 21.0.13.1.2-1.0}. */
    private static boolean isOlder(final JvmSpec spec, final String fixed) {
        final int dash = fixed.indexOf('-');
        final Optional<JvmVersion> fixedVersion = JvmVersion.parse(dash < 0 ? fixed : fixed.substring(0, dash));
        if (fixedVersion.isEmpty()) {
            // Not a version this scanner understands: do not report the JVM clean
            return true;
        }
        final int comparison = spec.parsed().compareTo(fixedVersion.get());
        if (comparison != 0) {
            return comparison < 0;
        }
        final Optional<String> jvmBuild = build(spec.version());
        final Optional<String> fixedBuild = dash < 0 ? Optional.empty() : Optional.of(fixed.substring(dash + 1));
        return jvmBuild.isPresent() && fixedBuild.isPresent() && Versions.compare(jvmBuild.get(), fixedBuild.get()) < 0;
    }

    private static Optional<String> build(final String version) {
        final Matcher matcher = BUILD.matcher(version);
        return matcher.find() ? Optional.of(matcher.group(1)) : Optional.empty();
    }

    private static VulnerabilityRecord record(final OpenJdkVex vex, final OpenJdkVex.Stream stream,
            final Assessment assessment, final SbomComponent jvm) {
        final VexMetadata metadata = vex.metadata();
        final SourceRef redHat = SourceRef.redHat(vex.cve());
        final VulnerabilityRecord record = new VulnerabilityRecord(vex.cve(), redHat)
                .addReference(new VulnerabilityReference(vex.cve(), redHat))
                .addReference(new VulnerabilityReference(vex.cve(), SourceRef.nvd(vex.cve())))
                .addCwes(metadata.cwes())
                .describe(metadata.summary(), metadata.description())
                .dates(metadata.releaseDate(), null)
                .prependRatings(metadata.ratings());
        record.detection(DETECTION);
        stream.advisories().forEach(id -> record.addAdvisory(Advisory.of(id)));
        record.analysis(new Analysis(AnalysisState.IN_TRIAGE, null, assessment.detail()));
        record.addAffected(new AffectedComponent(jvm.bomRef(), jvm.version(), assessment.fixed()));
        return record;
    }
}
