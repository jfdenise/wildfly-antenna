/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.engine;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.cyclonedx.exception.GeneratorException;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.cache.CacheBucket;
import org.wildfly.cve.scanner.cache.DiskResponseCache;
import org.wildfly.cve.scanner.cache.ResponseCache;
import org.wildfly.cve.scanner.cyclonedx.SbomEnricher;
import org.wildfly.cve.scanner.http.JdkJsonHttpClient;
import org.wildfly.cve.scanner.http.JsonHttpClient;
import org.wildfly.cve.scanner.model.Ecosystem;
import org.wildfly.cve.scanner.model.ProductCpe;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;
import org.wildfly.cve.scanner.osv.OsvClient;
import org.wildfly.cve.scanner.osv.OsvQuery;
import org.wildfly.cve.scanner.osv.OsvVulnerability;
import org.wildfly.cve.scanner.redhat.RedHatSecurityClient;
import org.wildfly.cve.scanner.redhat.VexDocument;
import org.wildfly.cve.scanner.sbom.ProductCpes;
import org.wildfly.cve.scanner.sbom.SbomReader;
import org.wildfly.cve.scanner.sbom.ScannedSbom;

/**
 * Scans an SBOM for known vulnerabilities.
 * <p>
 * Every component is checked against OSV.dev. Components built by Red Hat (downstream components) are also checked
 * against the Red Hat security data of the product the SBOM describes, which is authoritative for them: it knows the
 * backported fixes and the advisories.
 */
public final class CveScanner {

    private static final String USER_AGENT = "wildfly-cve-scanner";

    private final ScanOptions options;
    private final ScanLog log;
    private final OsvClient osv;
    private final RedHatSecurityClient redHat;
    private final ParallelLookups lookups;

    /**
     * @param options the settings of the scans
     * @param http the client used to reach the services
     * @param cache the cache of the answers of the services
     */
    public CveScanner(final ScanOptions options, final JsonHttpClient http, final ResponseCache cache) {
        this.options = options;
        this.log = options.log();
        this.osv = new OsvClient(http, cache, log);
        this.redHat = new RedHatSecurityClient(http, cache);
        this.lookups = new ParallelLookups(options.workers(), log, cache);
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
     * Scans an SBOM file and writes it enriched with the vulnerabilities found, as a CycloneDX JSON file.
     *
     * @param input the CycloneDX JSON SBOM, gzip compressed or not, or a directory containing it, see
     *        {@link SbomReader#read(Path)}
     * @param output the file to write
     * @return the result of the scan
     * @throws IOException if the output cannot be written
     * @throws IllegalArgumentException if the input contains no readable CycloneDX document
     */
    public ScanResult scan(final Path input, final Path output) throws IOException {
        final ScannedSbom sbom = SbomReader.read(input);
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
                ? sbom.productCpes().withScope(options.cpeScope())
                : ProductCpes.overridden(options.cpeOverride(), options.cpeScope());
        log.info("Product CPEs: " + cpes.all().stream().map(ProductCpe::cpe).toList());

        final List<ComponentScan> scans = lookUpOsv(sbom.components(), cpes);
        final long downstream = scans.stream().filter(ComponentScan::isDownstream).count();
        log.info("Components: " + downstream + " downstream (OSV and Red Hat), " + (scans.size() - downstream)
                + " upstream (OSV only)");

        final RedHatFindings findings = lookUpRedHat(scans);
        final List<VulnerabilityRecord> vulnerabilities = VulnerabilityCorrelator.correlate(scans, findings);
        log.info("Found " + vulnerabilities.size() + " vulnerabilities");

        final Set<String> affectedRefs = new LinkedHashSet<>();
        vulnerabilities.forEach(v -> v.affected().forEach(a -> affectedRefs.add(a.bomRef())));
        final List<SbomComponent> affected = sbom.components().stream()
                .filter(c -> affectedRefs.contains(c.bomRef())).toList();
        return new ScanResult(sbom.components().size(), (int) downstream, vulnerabilities, affected);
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
                "OSV vulnerability", CacheBucket.OSV_VULNERABILITY);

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
            log.info("No Red Hat product CPE applies to the components, skipping Red Hat security data");
            return new RedHatFindings(Map.of(), Map.of());
        }
        final Set<String> candidates = new TreeSet<>();
        final Set<String> packages = new TreeSet<>();
        for (ComponentScan scan : scans) {
            if (!scan.isDownstream()) {
                continue;
            }
            for (OsvVulnerability vulnerability : scan.osvVulnerabilities()) {
                if (vulnerability.id().startsWith("CVE-")) {
                    candidates.add(vulnerability.id());
                }
                candidates.addAll(vulnerability.cveAliases());
            }
            if (scan.component().ecosystem() == Ecosystem.MAVEN && !scan.component().name().isEmpty()) {
                packages.add(scan.component().name());
            }
        }

        final Map<String, List<String>> cvesByPackage = withoutEmpty(
                lookups.run(packages, redHat::findCves, "Red Hat package", CacheBucket.REDHAT_PACKAGE));
        cvesByPackage.values().forEach(candidates::addAll);

        final Map<String, VexDocument> vexByCve = lookups.run(candidates, cve -> redHat.fetchVex(cve).orElse(null),
                "Red Hat VEX document", CacheBucket.CSAF_VEX);
        return new RedHatFindings(cvesByPackage, vexByCve);
    }

    private static Map<String, List<String>> withoutEmpty(final Map<String, List<String>> map) {
        final Map<String, List<String>> result = new LinkedHashMap<>();
        map.forEach((k, v) -> {
            if (!v.isEmpty()) {
                result.put(k, v);
            }
        });
        return result;
    }
}
