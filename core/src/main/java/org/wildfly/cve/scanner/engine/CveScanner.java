/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.engine;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

import org.cyclonedx.exception.GeneratorException;
import org.cyclonedx.model.Component;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.cache.CacheBucket;
import org.wildfly.cve.scanner.cache.DiskResponseCache;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.cyclonedx.SbomEnricher;
import org.wildfly.cve.scanner.http.JdkJsonHttpClient;
import org.wildfly.cve.scanner.exploit.EpssClient;
import org.wildfly.cve.scanner.exploit.KevClient;
import org.wildfly.cve.scanner.http.JsonHttpClient;
import org.wildfly.cve.scanner.model.EpssScore;
import org.wildfly.cve.scanner.model.KnownExploited;
import org.wildfly.cve.scanner.model.Owner;
import org.wildfly.cve.scanner.model.ProductCpe;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;
import org.wildfly.cve.scanner.nvd.CpeMappings;
import org.wildfly.cve.scanner.nvd.NvdClient;
import org.wildfly.cve.scanner.nvd.NvdVulnerability;
import org.wildfly.cve.scanner.osv.OsvClient;
import org.wildfly.cve.scanner.osv.OsvQuery;
import org.wildfly.cve.scanner.osv.OsvVulnerability;
import org.wildfly.cve.scanner.jvm.AdoptiumReleases;
import org.wildfly.cve.scanner.jvm.JvmScanner;
import org.wildfly.cve.scanner.jvm.JvmSpec;
import org.wildfly.cve.scanner.jvm.JvmVersion;
import org.wildfly.cve.scanner.jvm.RedHatJvmScanner;
import org.wildfly.cve.scanner.jvm.TemurinVdrClient;
import org.wildfly.cve.scanner.redhat.OpenJdkVex;
import org.wildfly.cve.scanner.redhat.RedHatSecurityClient;
import org.wildfly.cve.scanner.redhat.VexDocument;
import org.wildfly.cve.scanner.sbom.DeploymentSbom;
import org.wildfly.cve.scanner.sbom.ProductCpes;
import org.wildfly.cve.scanner.sbom.SbomReader;
import org.wildfly.cve.scanner.sbom.ScannedSbom;
import org.wildfly.cve.scanner.platform.PlatformDetection;
import org.wildfly.cve.scanner.platform.PlatformFindingRules;
import org.wildfly.cve.scanner.platform.PlatformRules;
import org.wildfly.cve.scanner.suppression.Suppressions;
import org.wildfly.cve.scanner.suppression.SuppressionsSource;

/**
 * Scans an SBOM for known vulnerabilities.
 * <p>
 * Every component is checked against OSV.dev. Components built by Red Hat (downstream components) are also checked
 * against the Red Hat CSAF VEX data of the product the SBOM describes, which is authoritative for them: it knows the
 * backported fixes and the advisories.
 * <p>
 * Optionally (see {@link ScanOptions#nvdFallback()}), an upstream component OSV.dev reports nothing for is looked up
 * in NVD by CPE, provided its artifact is in the curated CPE mappings: OSV.dev is the primary source, NVD only fills
 * its gaps, and only where the CPE is known to be the right one.
 * <p>
 * When the options name a JVM (see {@link ScanOptions#jvm()}), its OpenJDK vulnerabilities, from the Temurin VDR, are
 * reported as well, as the ones of one more component that is not in the SBOM.
 * <p>
 * The suppressions of the options (vulnerabilities triaged as not affecting WildFly) are only applied to an SBOM without
 * any downstream component, that is a WildFly SBOM, never to a JBoss EAP one.
 */
public final class CveScanner {

    private static final String USER_AGENT = "wildfly-antenna";

    private final ScanOptions options;
    private final ScanLog log;
    private final OsvClient osv;
    private final RedHatSecurityClient redHat;
    private final ParallelLookups lookups;
    private final SuppressionsSource suppressionsSource;
    private final KevClient kev;
    private final EpssClient epss;
    private final JsonHttpClient http;
    private final ResponseCache cache;

    /**
     * @param options the settings of the scans
     * @param http the client used to reach the services
     * @param cache the cache of the answers of the services
     */
    public CveScanner(final ScanOptions options, final JsonHttpClient http, final ResponseCache cache) {
        this.options = options;
        this.log = options.log();
        this.osv = new OsvClient(http, cache, log, options.cacheMaxAge(), options.documentMaxAge());
        this.redHat = new RedHatSecurityClient(http, cache, log, options.cacheMaxAge(), options.documentMaxAge());
        this.lookups = new ParallelLookups(options.workers(), log, cache);
        this.suppressionsSource = new SuppressionsSource(http, cache, log);
        this.kev = new KevClient(http, cache, log);
        this.epss = new EpssClient(http, cache, log);
        this.http = http;
        this.cache = cache;
    }

    /**
     * Creates a scanner reaching the services over HTTPS, and caching their answers in the directory of the options,
     * if any.
     *
     * @param options the settings of the scans
     * @return the scanner
     */
    public static CveScanner create(final ScanOptions options) {
        final ResponseCache cache = options.cacheDirectory() == null
                ? ResponseCache.disabled()
                : new DiskResponseCache(options.cacheDirectory());
        return new CveScanner(options, new JdkJsonHttpClient(options.timeout(), USER_AGENT), cache);
    }

    /**
     * Scans an SBOM file. Nothing is written, see {@link #scan(Path, Path)} to write the SBOM enriched with the
     * vulnerabilities found.
     *
     * @param input the CycloneDX JSON SBOM, gzip compressed or not, a directory containing it (an installation, whose
     *        deployments are scanned too, see {@link DeploymentSbom}), or a bootable JAR, see
     *        {@link SbomReader#read(Path)}
     * @return the result of the scan
     * @throws IOException if the input cannot be read
     * @throws IllegalArgumentException if the input contains no readable CycloneDX document
     */
    public ScanResult scan(final Path input) throws IOException {
        return scan(read(input));
    }

    /**
     * Reads the SBOM of the input. For an installation (a directory) the deployments it contains, in
     * {@code standalone/deployments} and in the content repository, are added to the SBOM, as applications.
     */
    private ScannedSbom read(final Path input) {
        final ScannedSbom sbom = SbomReader.read(input);
        if (Files.isDirectory(input) && DeploymentSbom.addDeployments(sbom.bom(), input, log) > 0) {
            return SbomReader.read(sbom.bom());
        }
        return sbom;
    }

    /**
     * Scans an SBOM file and writes it enriched with the vulnerabilities found, as a CycloneDX JSON file.
     *
     * @param input the CycloneDX JSON SBOM, gzip compressed or not, a directory containing it (an installation, whose
     *        deployments are scanned too, see {@link DeploymentSbom}), or a bootable JAR, see
     *        {@link SbomReader#read(Path)}
     * @param output the file to write
     * @return the result of the scan
     * @throws IOException if the output cannot be written
     * @throws IllegalArgumentException if the input contains no readable CycloneDX document
     */
    public ScanResult scan(final Path input, final Path output) throws IOException {
        final ScannedSbom sbom = read(input);
        final ScanResult result = scan(sbom);
        try {
            SbomEnricher.write(sbom.bom(), result, output);
        } catch (GeneratorException e) {
            throw new IOException("Failed to write " + output + ": " + e.getMessage(), e);
        }
        return result;
    }

    /**
     * Scans an SBOM. The document itself is not modified, see {@link SbomEnricher} to record the result in it.
     *
     * @param sbom the SBOM
     * @return the result of the scan
     */
    public ScanResult scan(final ScannedSbom sbom) {
        final ProductCpes cpes = options.cpeOverride() == null
                ? sbom.productCpes()
                : ProductCpes.overridden(options.cpeOverride());
        log.info("Product CPEs: " + cpes.all().stream().map(ProductCpe::cpe).toList());

        List<ComponentScan> scans = lookUpOsv(sbom.components(), cpes);
        final long downstream = scans.stream().filter(ComponentScan::isDownstream).count();
        log.info("Components: " + downstream + " downstream (OSV and Red Hat), " + (scans.size() - downstream)
                + " upstream (OSV only)");
        if (options.nvdFallback()) {
            scans = lookUpNvd(scans);
        }
        scans = suppress(scans, downstream);

        final RedHatFindings findings = lookUpRedHat(scans);
        final List<VulnerabilityRecord> vulnerabilities = VulnerabilityCorrelator.correlate(scans, findings);
        log.info("Found " + vulnerabilities.size() + " vulnerabilities");
        final JvmScanner.Findings jvm = scanJvm(vulnerabilities);
        addExploitData(vulnerabilities);
        markNotApplicable(vulnerabilities, sbom);

        final Set<String> affectedRefs = new LinkedHashSet<>();
        vulnerabilities.forEach(v -> v.affected().forEach(a -> affectedRefs.add(a.bomRef())));
        final List<SbomComponent> affected = new ArrayList<>(sbom.components().stream()
                .filter(c -> affectedRefs.contains(c.bomRef())).toList());
        if (jvm != null && affectedRefs.contains(jvm.jvm().bomRef())) {
            affected.add(jvm.jvm());
        }
        return new ScanResult(sbom.components().size(), (int) downstream, vulnerabilities, affected,
                jvm == null ? null : jvm.jvm(), sbom.components(), deployments(sbom));
    }

    /**
     * @return the names of the deployments of the SBOM: its {@code application} components, as {@link SbomReader}
     *         takes them
     */
    private static List<String> deployments(final ScannedSbom sbom) {
        final List<String> names = new ArrayList<>();
        if (sbom.bom().getComponents() != null) {
            for (Component component : sbom.bom().getComponents()) {
                if (component.getType() == Component.Type.APPLICATION && component.getName() != null) {
                    names.add(component.getGroup() == null || component.getGroup().isEmpty() ? component.getName()
                            : component.getGroup() + ":" + component.getName());
                }
            }
        }
        return names;
    }

    /**
     * Applies the Jakarta EE rules: a vulnerability that does not apply to the platform of the server or to its JVM,
     * for example one that needs the Security Manager on Jakarta EE 11, is kept, with an analysis stating that it is not
     * affected.
     */
    private void markNotApplicable(final List<VulnerabilityRecord> vulnerabilities, final ScannedSbom sbom) {
        final PlatformDetection platform = PlatformDetection.detect(sbom.components(), PlatformRules.bundled());
        final List<String> marked = PlatformFindingRules.bundled().apply(vulnerabilities, platform, options.jvm());
        if (!marked.isEmpty()) {
            log.info(marked.size() + " vulnerabilities do not apply to this server: " + marked);
        }
    }

    /**
     * Adds the vulnerabilities of the JVM of the options, if any, to {@code vulnerabilities}. A vulnerability already
     * found on a component is the same CVE, so the JVM is recorded as affected by it rather than listing it twice.
     *
     * @return the findings of the JVM, {@code null} if there is none to scan or it could not be scanned
     */
    private JvmScanner.Findings scanJvm(final List<VulnerabilityRecord> vulnerabilities) {
        if (options.jvm() == null) {
            return null;
        }
        final JvmScanner.Findings findings = options.jvm().vendor().redHat()
                ? scanRedHatJvm(options.jvm())
                : scanCommunityJvm(options.jvm());
        if (findings == null) {
            return null;
        }
        for (VulnerabilityRecord vulnerability : findings.vulnerabilities()) {
            final Optional<VulnerabilityRecord> existing = vulnerabilities.stream()
                    .filter(v -> v.id().equals(vulnerability.id())).findFirst();
            if (existing.isPresent()) {
                vulnerability.affected().forEach(existing.get()::addAffected);
            } else {
                vulnerabilities.add(vulnerability);
            }
        }
        return findings;
    }

    /**
     * Scans a community build of OpenJDK, such as Eclipse Temurin, with the VDR, once its release and, from
     * {@link AdoptiumReleases#FIRST_CHECKED}, its version are known to exist.
     *
     * @return the findings, {@code null}, after a warning, if the version does not exist or the data is not available
     */
    private JvmScanner.Findings scanCommunityJvm(final JvmSpec jvm) {
        final Set<JvmVersion> releases;
        try {
            releases = new AdoptiumReleases(http, cache, log, options.cacheMaxAge()).releases(jvm.feature());
        } catch (LookupException e) {
            // The data of the vulnerabilities is what the scan needs, a list that cannot be read is not a reason
            log.warn("The version of the JVM " + jvm.display() + " could not be checked: " + e.getMessage());
            return scanCommunityVulnerabilities(jvm);
        }
        if (releases.isEmpty()) {
            log.invalid("JVM " + jvm.display() + " not scanned: OpenJDK has no release " + jvm.feature()
                    + " known to Adoptium, check the version (see 'java -version')");
            return null;
        }
        if (jvm.feature() >= AdoptiumReleases.FIRST_CHECKED
                && !releases.contains(jvm.parsed())) {
            log.invalid("JVM " + jvm.display() + " not scanned: " + jvm.version() + " is not a version of OpenJDK "
                    + jvm.feature() + " known to Adoptium, check the version (see 'java -version')");
            return null;
        }
        return scanCommunityVulnerabilities(jvm);
    }

    private JvmScanner.Findings scanCommunityVulnerabilities(final JvmSpec jvm) {
        return new JvmScanner(new TemurinVdrClient(http, cache, log, options.cacheMaxAge()), log).scan(jvm).orElse(null);
    }

    /**
     * Scans the Red Hat build of OpenJDK: the CVEs Red Hat tracks for the package of its release, then what their VEX
     * documents say about the stream. The community data does not apply, Red Hat backports fixes.
     *
     * @return the findings, {@code null}, after a warning, if Red Hat cannot be asked: a JVM that is not scanned is
     *         never reported as free of vulnerabilities
     */
    private JvmScanner.Findings scanRedHatJvm(final JvmSpec jvm) {
        final String packageName = "java-" + jvm.feature() + "-openjdk";
        final Set<String> cves;
        final Map<String, OpenJdkVex> documents;
        try {
            cves = redHat.findCves(packageName);
            documents = lookups.run(cves, cve -> redHat.fetchOpenJdkVex(cve).orElse(null),
                    "Red Hat OpenJDK VEX document", CacheBucket.OPENJDK_VEX, options.documentMaxAge());
        } catch (LookupException e) {
            log.warn("JVM " + jvm.display() + " not scanned: Red Hat security data is not available: " + e.getMessage());
            return null;
        }
        if (cves.isEmpty()) {
            log.warn("JVM " + jvm.display() + " not scanned: Red Hat knows no CVE of " + packageName);
            return null;
        }
        if (documents.size() < cves.size()) {
            // The lookups that failed were warned about, the answer is incomplete
            log.warn("JVM " + jvm.display() + ": " + (cves.size() - documents.size()) + " of the " + cves.size()
                    + " CVEs of " + packageName + " could not be read, the vulnerabilities of the JVM are incomplete");
        }
        if (!RedHatJvmScanner.isKnownBuild(jvm, documents)) {
            log.invalid("JVM " + jvm.display() + " not scanned: " + jvm.version() + " is not a build of the Red Hat build of "
                    + "OpenJDK " + jvm.feature() + " that fixes a vulnerability, check the version of the package "
                    + "(see 'rpm -q " + packageName + "')");
            return null;
        }
        return new RedHatJvmScanner(log).scan(jvm, documents);
    }

    /**
     * Records which vulnerabilities are known to be exploited (CISA KEV) and their EPSS score, each one only when its
     * option is on. Only CVE ids are looked up, the other vulnerabilities (GHSA ids and so on) have neither.
     */
    private void addExploitData(final List<VulnerabilityRecord> vulnerabilities) {
        if (!options.kev() && !options.epss()) {
            return;
        }
        final Set<String> cves = new TreeSet<>();
        vulnerabilities.stream().map(VulnerabilityRecord::id).filter(id -> id.startsWith("CVE-")).forEach(cves::add);
        if (cves.isEmpty()) {
            return;
        }
        if (options.kev()) {
            final Map<String, KnownExploited> exploited = kev.lookUp(cves);
            vulnerabilities.forEach(v -> v.knownExploited(exploited.get(v.id())));
            log.info(exploited.size() + " of " + cves.size() + " CVEs are known to be exploited (CISA KEV)");
        }
        if (options.epss()) {
            final Map<String, EpssScore> scores = epss.scores(cves);
            vulnerabilities.forEach(v -> v.epss(scores.get(v.id())));
            log.info(scores.size() + " of " + cves.size() + " CVEs have an EPSS score");
        }
    }

    /**
     * Drops the vulnerabilities triaged as not affecting WildFly. Nothing is dropped, and the suppressions are not even
     * fetched, as soon as the SBOM contains a downstream component: the suppressions describe WildFly, not JBoss EAP.
     * They are the triage of the WildFly team about the server, so they never apply to a component of an application.
     */
    private List<ComponentScan> suppress(final List<ComponentScan> scans, final long downstream) {
        if (options.suppressions() == null) {
            return scans;
        }
        if (downstream > 0) {
            log.info("Suppressions not applied: the SBOM contains Red Hat built components, they only apply to WildFly");
            return scans;
        }
        final Suppressions suppressions = suppressionsSource.load(options.suppressions(), LocalDate.now());
        if (suppressions.isEmpty()) {
            return scans;
        }
        log.info("Suppressions: " + suppressions.size() + " rules from " + options.suppressions());
        if (suppressions.expired() > 0) {
            log.info(suppressions.expired() + " expired suppressions ignored");
        }
        int count = 0;
        final List<ComponentScan> result = new ArrayList<>();
        for (ComponentScan scan : scans) {
            if (scan.component().owner().type() == Owner.Type.APPLICATION) {
                result.add(scan);
                continue;
            }
            final List<OsvVulnerability> kept = new ArrayList<>();
            for (OsvVulnerability vulnerability : scan.osvVulnerabilities()) {
                final List<String> ids = new ArrayList<>(vulnerability.cveAliases());
                ids.add(vulnerability.id());
                final Optional<String> rule = suppressions.find(scan.component(), ids);
                if (rule.isPresent()) {
                    count++;
                    log.debug("Suppressed " + vulnerability.primaryId() + " on " + scan.component().displayName() + " ("
                            + rule.get() + ")");
                } else {
                    kept.add(vulnerability);
                }
            }
            final List<NvdVulnerability> keptNvd = new ArrayList<>();
            for (NvdVulnerability vulnerability : scan.nvdVulnerabilities()) {
                final Optional<String> rule = suppressions.find(scan.component(), List.of(vulnerability.id()));
                if (rule.isPresent()) {
                    count++;
                    log.debug("Suppressed " + vulnerability.id() + " on " + scan.component().displayName() + " ("
                            + rule.get() + ")");
                } else {
                    keptNvd.add(vulnerability);
                }
            }
            result.add(new ComponentScan(scan.component(), scan.cpe(), kept, keptNvd));
        }
        log.info("Suppressed " + count + " vulnerabilities on components");
        return result;
    }

    /**
     * Asks NVD about the upstream components OSV.dev reports nothing for, whose artifact has a CPE in the mappings.
     * NVD matches the CPE of the exact version against its version ranges, so the CVEs returned affect that version.
     */
    private List<ComponentScan> lookUpNvd(final List<ComponentScan> scans) {
        final CpeMappings mappings = CpeMappings.load(options.cpeMappings(), http, log);
        final NvdClient nvd = new NvdClient(http, cache, log, options.nvdApiKey());
        final Map<String, String> cpeByComponent = new LinkedHashMap<>();
        for (ComponentScan scan : scans) {
            if (!scan.isDownstream() && scan.osvVulnerabilities().isEmpty()) {
                mappings.resolve(scan.component()).ifPresent(cpe -> cpeByComponent.put(scan.component().bomRef(), cpe));
            }
        }
        final Set<String> distinct = new TreeSet<>(cpeByComponent.values());
        if (distinct.isEmpty()) {
            return scans;
        }
        final int missing = (int) distinct.stream().filter(cpe -> !nvd.isCached(cpe)).count();
        if (missing == 0) {
            log.progress("Asking NVD about " + distinct.size() + " components OSV.dev reports nothing for (all cached)");
        } else {
            final long seconds = (nvd.requestInterval().multipliedBy(missing).toMillis() + 999) / 1000;
            log.progress("Asking NVD about " + distinct.size() + " components OSV.dev reports nothing for ("
                    + (distinct.size() - missing) + " cached), at least " + seconds + " s for the " + missing
                    + " requests, NVD limits their rate"
                    + (options.nvdApiKey() == null ? " (set NVD_API_KEY to make it faster)" : ""));
        }
        final int step = Math.max(1, missing / 10);
        final Map<String, List<NvdVulnerability>> byCpe = new LinkedHashMap<>();
        int done = 0;
        int downloaded = 0;
        for (String cpe : distinct) {
            final boolean cached = nvd.isCached(cpe);
            byCpe.put(cpe, nvd.lookUp(cpe));
            log.debug("NVD " + (++done) + "/" + distinct.size() + " " + cpe + ": " + byCpe.get(cpe).size());
            if (!cached && (++downloaded % step == 0 || downloaded == missing)) {
                log.progress("  NVD lookups: " + downloaded + "/" + missing + " (" + downloaded * 100 / missing + "%)");
            }
        }
        final List<ComponentScan> result = new ArrayList<>();
        int found = 0;
        for (ComponentScan scan : scans) {
            final String cpe = cpeByComponent.get(scan.component().bomRef());
            final List<NvdVulnerability> vulnerabilities = cpe == null ? List.of() : byCpe.get(cpe);
            found += vulnerabilities.size();
            result.add(new ComponentScan(scan.component(), scan.cpe(), scan.osvVulnerabilities(), vulnerabilities));
        }
        log.info("NVD found " + found + " vulnerabilities not reported by OSV.dev");
        return result;
    }

    private List<ComponentScan> lookUpOsv(final List<SbomComponent> components, final ProductCpes cpes) {
        final Map<SbomComponent, OsvQuery> queries = new LinkedHashMap<>();
        for (SbomComponent component : components) {
            final OsvQuery query = OsvQuery.forComponent(component);
            if (query != null) {
                queries.put(component, query);
            }
        }
        final List<OsvQuery> distinctQueries = new ArrayList<>(new LinkedHashSet<>(queries.values()));
        final Map<OsvQuery, List<String>> idsByQuery = osv.findVulnerabilityIds(distinctQueries);

        final Set<String> ids = new TreeSet<>();
        idsByQuery.values().forEach(ids::addAll);
        final Map<String, OsvVulnerability> details = lookups.run(ids, id -> osv.fetchVulnerability(id).orElse(null),
                "OSV vulnerability", CacheBucket.OSV_VULNERABILITY, options.documentMaxAge());

        final List<ComponentScan> scans = new ArrayList<>();
        for (SbomComponent component : components) {
            final OsvQuery query = queries.get(component);
            final List<OsvVulnerability> vulnerabilities = new ArrayList<>();
            if (query != null) {
                for (String id : idsByQuery.getOrDefault(query, List.of())) {
                    vulnerabilities.add(details.getOrDefault(id, OsvVulnerability.unknown(id)));
                }
            }
            scans.add(new ComponentScan(component, cpes.resolve(component).orElse(null), vulnerabilities));
        }
        return scans;
    }

    private RedHatFindings lookUpRedHat(final List<ComponentScan> scans) {
        // Only downstream components have a Red Hat CPE, no CPE means nothing to ask Red Hat
        if (scans.stream().noneMatch(ComponentScan::isDownstream)) {
            log.info("No Red Hat product CPE applies to the components, skipping Red Hat CSAF VEX data");
            return new RedHatFindings(Map.of());
        }
        final Set<String> candidates = new TreeSet<>();
        final Set<String> packages = new TreeSet<>();
        for (ComponentScan scan : scans) {
            if (!scan.isDownstream()) {
                continue;
            }
            packages.add(scan.component().name());
            for (OsvVulnerability vulnerability : scan.osvVulnerabilities()) {
                if (vulnerability.id().startsWith("CVE-")) {
                    candidates.add(vulnerability.id());
                }
                candidates.addAll(vulnerability.cveAliases());
            }
        }

        final Map<String, Set<String>> packageCves = lookups.run(packages, redHat::findCves, "Red Hat package",
                CacheBucket.REDHAT_PACKAGE, options.cacheMaxAge());
        packageCves.values().forEach(candidates::addAll);

        final Map<String, VexDocument> vexByCve = lookups.run(candidates, cve -> redHat.fetchVex(cve).orElse(null),
                "Red Hat VEX document", CacheBucket.CSAF_VEX, options.documentMaxAge());
        return new RedHatFindings(vexByCve);
    }
}
