# Architecture

This document describes how `wildfly-antenna` is built: the modules, the scan pipeline, and the design decisions
behind it. What the scanner reports and from which source is in [specification.md](specification.md). How to run it is
in [cli.md](cli.md).

## Purpose

The scanner takes a CycloneDX SBOM of a WildFly or JBoss EAP distribution and writes the same SBOM enriched with the
known vulnerabilities of its components.

The central design decision is that **a component is either upstream or downstream, and the two are not scanned the
same way**:

- An **upstream** component is a community build. Its vulnerabilities come from public vulnerability databases, matched
  on the exact package and version.
- A **downstream** component is a Red Hat build (JBoss EAP). Red Hat backports fixes without changing the upstream
  version, so a database keyed on upstream versions reports vulnerabilities Red Hat has already fixed. For these
  components Red Hat's own security data is authoritative.

Every other choice (what is queried, what is suppressed, how confident a finding is) follows from this split.

## Modules

```
wildfly-antenna (parent, org.wildfly.tools)
├── core      the library: everything below
├── manifest  scans WildFly channel manifests (needs Maven, see below)
└── cli       picocli command line, shaded into one executable jar
```

`core` has no command line dependency and no Maven resolution dependency. The CLI and the Maven plugin (the `securityScan` option of its `provision`,
`package` and `image` goals, see [cli.md](cli.md) for the CLI) are
thin front ends over `CveScanner.create(ScanOptions).scan(input, output)`.

### Packages of `core` (`org.wildfly.cve.scanner`)

| Package | Responsibility |
|---|---|
| `sbom` | Locates and reads the input (SBOM file, compressed SBOM, installation directory, bootable JAR). Classifies components as upstream or downstream (`ProductCpes`). |
| `model` | Scanner model, independent of any SBOM format: `SbomComponent`, `VulnerabilityRecord`, `AffectedComponent`, `Analysis`, `SeverityRating`. |
| `osv` | OSV.dev client and parser: batch query by package and version, vulnerability documents. |
| `redhat` | Red Hat client and parser: package search, CSAF VEX documents, VEX state interpretation. |
| `nvd` | NVD CVE API client, and the curated Maven artifact to CPE mapping (the NVD fallback). |
| `suppression` | The WildFly triage rules: loading, expiry, matching. |
| `exploit` | CISA KEV and FIRST EPSS enrichment. |
| `engine` | The orchestration: `CveScanner`, `ScanOptions`, `VulnerabilityCorrelator`, `ParallelLookups`. |
| `cyclonedx` | Writes the result into the CycloneDX document (`SbomEnricher`, `VulnerabilityMapper`). |
| `report` | The findings table printed by the CLI. |
| `cache`, `http` | Disk cache of answers, and the HTTP client (abstracted so the whole scanner is tested offline). |

### Module `manifest` (`org.wildfly.cve.scanner.manifest`)

Scans the streams of WildFly channel manifests instead of an SBOM. It is a module of its own because it depends on
Maven resolution (`wildfly-glow-maven-resolver`, `channel-core`), which `core` must not.

| Class | Responsibility |
|---|---|
| `ManifestResolver` | Parses `groupId:artifactId[:version]`, a missing version being resolved to the latest final one (`getLatestFinalVersion` over `[0,)`: no Alpha, Beta, CR or SNAPSHOT), resolves the manifest artifact (classifier `manifest`, extension `yaml`) with the WildFly Glow Maven resolver (user Maven settings, else Central, Red Hat GA, JBoss and Spring repositories; local repository as cache), then the manifests it `requires`, each loaded once. |
| `ManifestSbom` | Turns the streams into an in-memory `ScannedSbom`: one `pkg:maven` component per stream with a fixed version. A stream with a version pattern is skipped, a stream already provided by another manifest is not repeated. No CPE, so every component is upstream. |
| `ManifestScanner` | Resolves, builds the SBOM and calls `CveScanner.scan(ScannedSbom)`. |

Nothing is written: no SBOM, only the `ScanResult` rendered as the findings table. A manifest lists the versions of the
artifacts WildFly uses, so the scan is upstream only (OSV.dev, and the WildFly suppressions).

## Scan pipeline

```mermaid
flowchart TD
    A[Input: SBOM, .gz, directory, bootable JAR] --> B[SbomReader: components + product CPEs]
    B --> C{Per component:<br/>Red Hat built?}
    C -->|upstream| U[OSV.dev<br/>exact package + version]
    C -->|downstream| D1[OSV.dev]
    C -->|downstream| D2[Red Hat package search<br/>+ CSAF VEX per CVE]
    U --> N{OSV found nothing<br/>and artifact mapped?}
    N -->|yes, --nvd-fallback| NVD[NVD by CPE and version]
    N -->|no| S
    NVD --> S
    S{SBOM has no<br/>downstream component?}
    S -->|yes| SUP[Apply WildFly suppressions]
    S -->|no| COR
    SUP --> COR
    D1 --> COR[VulnerabilityCorrelator:<br/>merge into one record per CVE]
    D2 --> COR
    COR --> X[KEV + EPSS enrichment]
    X --> W[SbomEnricher: write enriched CycloneDX]
    X --> T[FindingsTable]
```

`CveScanner.scan(ScannedSbom)` runs these steps in order:

1. **Read.** `SbomReader` flattens the nested components, recording for each the component it is nested in
   (`SbomComponent.shadedIn`, shown as `SHADED IN` in the table), completes missing group, name and version from the
   purl, and reads the product CPEs (the root component CPE and the `framework` components).
2. **Classify.** `ProductCpes.resolve(component)` returns a Red Hat CPE for a downstream component and nothing for an
   upstream one.
3. **OSV lookup (all components).** One batch query for all distinct packages, then one request per distinct
   vulnerability for its details.
4. **NVD fallback (optional, upstream only).** Components OSV reported nothing for, whose artifact is in the CPE
   mapping, are looked up in NVD by CPE.
5. **Suppressions (WildFly only).** Applied to OSV and NVD findings, and only when the SBOM contains no downstream
   component.
6. **Red Hat lookup (downstream only).** Skipped entirely when there is no downstream component.
7. **Correlate.** `VulnerabilityCorrelator` merges everything into one `VulnerabilityRecord` per CVE.
8. **Enrich with exploit data (optional).** CISA KEV and EPSS, each one only when enabled, for the CVE ids found.
9. **Write.** The CycloneDX `vulnerabilities` array replaces the one in the document, and the scanner is recorded in
   `metadata.tools`.

## Design decisions

**Per component, not per SBOM, for the source of truth.** One SBOM can mix Red Hat builds and upstream libraries (EAP
bundles both). Each component is classified on its own, so Red Hat data is never applied to an upstream library.
Applying the product CPE to every component produces false positives: injecting an EAP CPE into a WildFly SBOM raised
7 findings to 540.

**Per SBOM, for suppressions.** The WildFly triage rules describe WildFly. If any component is a Red Hat build, the SBOM
is treated as JBoss EAP and no suppression is applied, or even fetched. Applying a WildFly triage decision to EAP would
hide vulnerabilities that EAP may still have.

**OSV is the primary source for upstream.** OSV matches the exact ecosystem, package name and version and evaluates the
affected ranges itself. NVD matches on CPEs, which are fuzzy for Java libraries (the same CPE covers different
artifacts), and produces false positives that the WildFly team suppresses by hand. OSV avoids most of them.

**NVD is a bounded fallback, not a second opinion.** It is asked only where OSV is silent and a curated mapping says the
CPE is right for the artifact. Its findings are labelled lower confidence. See the specification for the rules.

**Enrichment is separate from detection.** KEV and EPSS only add context to vulnerabilities already found. They never
add or remove a finding.

**Failure of an enrichment source never fails the scan.** An unreachable suppressions URL, KEV, EPSS or NVD degrades to
the last cached copy, or to nothing, with a warning. The detection sources behave the same way per request (a failed
OSV batch or a failed lookup uses the stale copy, else is logged and skipped). A missing or invalid local file given explicitly by the user is the
exception, it is an error.

**Everything is testable offline.** All network access goes through `JsonHttpClient` and `ResponseCache`. The tests use
a fake client with canned answers.

## Caching

`DiskResponseCache` stores one JSON file per answer under `<cache>/<bucket>/<key>.json`. The default directory is
`~/.wildfly-antenna-cache`.

| Bucket | Content | Expiry |
|---|---|---|
| `osv` | OSV query result per package and version | 24 hours |
| `osv_vuln` | OSV vulnerability document | 7 days |
| `rh_pkg` | Red Hat CVEs per package name | 24 hours |
| `csaf_vex` | Red Hat VEX document per CVE | 7 days |
| `kev` | CISA KEV catalog, reduced | 24 hours |
| `epss` | EPSS score per CVE (a CVE with no score is cached as empty) | 24 hours |
| `nvd` | NVD answer per CPE name | 24 hours |
| `suppressions` | Last suppressions document fetched from a URL | refreshed every scan |

The expiry of the first four buckets is `--cache-max-age` (24 hours), the documents being kept 7 times longer as they
rarely change. An expired entry is downloaded again, and falls back to the stale copy, with a warning, when the service
cannot be reached (`CachedFetch` for the single documents, `OsvClient` for the batches). An empty OSV answer expires like
any other, so a package without advisory is asked again the next day.

## Concurrency

`ParallelLookups` runs independent lookups (OSV vulnerability details, Red Hat package searches, VEX documents) on a
fixed pool of `--workers` threads (default 20). A lookup that fails is logged and left out. NVD is queried
sequentially, one request at a time, to respect its rate limit.

Red Hat answers HTTP 403 (not only 429) when it receives too many requests. `JdkJsonHttpClient` retries such a request up
to 5 times, honouring `Retry-After` or backing off exponentially, and `LookupException.isThrottled()` identifies it.
`ParallelLookups` groups the lookups that are still refused in a single warning, instead of one line per key, so an
incomplete result is not mistaken for a clean one.

## Output

`SbomEnricher` keeps the input document as is (spec version, metadata, components, dependencies) and sets its
`vulnerabilities` array. Each vulnerability has the CVE id, source, references, ratings, CWEs, description, advisories,
analysis (Red Hat only), the affected components with their fixed version, and properties for the exploit data and the
detection method. The output is CycloneDX JSON only.
