# Architecture

This document describes how `wildfly-antenna` is built: the modules, the scan pipeline, and the design decisions
behind it. What the scanner reports and from which source is in [specification.md](specification.md). How to run it is
in [cli.md](cli.md).

## Purpose

The scanner finds the known vulnerabilities of the components of a WildFly distribution, and prints them as
a table with a summary by severity. From the CycloneDX SBOM of a provisioned server it can also write the same SBOM
enriched with them, when asked to (`--enriched-sbom`). From a channel manifest it only prints the table.

The central design decision is that vulnerabilities are matched on the **exact package and version** of each component,
against public vulnerability databases. Every other choice (what is queried, what is suppressed, how confident a finding
is) follows from it.

## Modules

```
wildfly-antenna (parent, org.wildfly.tools)
├── core      the library: everything below
├── manifest  scans WildFly channel manifests (needs Maven, see below)
├── deployment-modules  asks a running server which modules its deployments depend on (needs the WildFly controller client, see below)
└── cli       picocli command line, shaded into one executable jar
```

`core` has no command line dependency and no Maven resolution dependency. The CLI and the Maven plugin (the `securityScan` option of its `provision`,
`package` and `image` goals, see [cli.md](cli.md) for the CLI) are
thin front ends over `CveScanner.create(ScanOptions).scan(input, output)`.

### Packages of `core` (`org.wildfly.cve.scanner`)

| Package | Responsibility |
|---|---|
| `sbom` | Locates and reads the input (SBOM file, compressed SBOM, installation directory, bootable JAR). |
| `model` | Scanner model, independent of any SBOM format: `SbomComponent`, `VulnerabilityRecord`, `AffectedComponent`, `Analysis`, `SeverityRating`. |
| `osv` | OSV.dev client and parser: batch query by package and version, vulnerability documents. |
| `nvd` | NVD CVE API client, and the curated Maven artifact to CPE mapping (the NVD fallback). |
| `suppression` | The WildFly triage rules: loading, expiry, matching. |
| `exploit` | CISA KEV and FIRST EPSS enrichment. |
| `jvm` | The JVM (`--jvm`): vendor and version parsing, the Temurin VDR client and the scan of a community JVM, and the scan of a Red Hat build of OpenJDK from its VEX documents, see [jvm.md](jvm.md). |
| `platform` | The Jakarta EE platform of the scanned components: the rules read from `jakartaee-platforms.properties` (`PlatformRules`, `VersionRange`) and the detection (`PlatformDetection`), and the rules of `jakartaee-rules.properties` (`PlatformFindingRules`) marking the findings that do not apply to the platform, see [jakartaee-platform.md](jakartaee-platform.md). |
| `engine` | The orchestration: `CveScanner`, `ScanOptions`, `VulnerabilityCorrelator`, `ParallelLookups`. |
| `cyclonedx` | Writes the result into the CycloneDX document (`SbomEnricher`, `VulnerabilityMapper`). |
| `report` | The findings table printed by the CLI. |
| `cache`, `http` | Disk cache of answers, and the HTTP client (abstracted so the whole scanner is tested offline). |

### Module `manifest` (`org.wildfly.cve.scanner.manifest`)

Scans the streams of WildFly channel manifests instead of an SBOM. It is a module of its own because it depends on
Maven resolution (`channel-core`, `maven-resolver`, `maven-resolver-supplier`), which `core` must not.

| Class | Responsibility |
|---|---|
| `ManifestResolver` | Parses `groupId:artifactId[:version]`, a missing version being resolved to the latest final one (all the versions of the manifest artifact, without the Alpha, Beta, Milestone, CR, RC and SNAPSHOT ones, the newest being kept), resolves the manifest artifact (classifier `manifest`, extension `yaml`) with the WildFly Channel Maven resolver (Maven Central only; `~/.m2/repository` as cache), then the manifests it `requires`, each loaded once. |
| `ManifestSbom` | Turns the streams into an in-memory `ScannedSbom`: one `pkg:maven` component per stream with a fixed version. A stream with a version pattern is skipped, a stream already provided by another manifest is not repeated. |
| `ManifestScanner` | Resolves, builds the SBOM and calls `CveScanner.scan(ScannedSbom)`. |

Nothing is written: no SBOM, only the `ScanResult` rendered as the findings table. A manifest lists the versions of the
artifacts WildFly uses, so the scan uses OSV.dev and the WildFly suppressions.

### Module `deployment-modules` (`org.wildfly.cve.scanner.deployment`)

Retrieves, from a **running standalone server**, the modules each deployment depends on, the first phase of
[application-reachability.md](application-reachability.md). It is a module of its own because it depends on the WildFly
controller client (and through it on JBoss Remoting, XNIO and Elytron), which `core` must not. The `cli` module uses it
for `--management-url`, see [cli.md](cli.md#deployment-modules).

| Class | Responsibility |
|---|---|
| `ManagementConnection` | Validates the management URL (`http` for a loopback address only, `https` for any host, no credentials in the URL, any path ignored) and connects like the WildFly CLI, with the controller client over `remote+http` or `remote+https`. On the same host no credentials are needed (`JBOSS-LOCAL-USER`); otherwise a user and a password are given by the caller, never read here. `https` uses the default TLS context, the verification cannot be disabled. |
| `ManagementExecutor` | Executes an operation, the seam that lets the collector be tested without a server. |
| `ModuleCollector` | Reads the server (it must be a standalone server in normal mode), lists the deployments, and for each one runs `list-modules(verbose=true)` for the deployment and its sub-deployments as one composite operation. A deployment that is not enabled, or that has no answer, is reported as **not collected**, which is not the same as "no dependency". |
| `ModuleCollection`, `DeploymentModules`, `ModuleDependency`, `ServerInfo` | The result: for each deployment (and sub-deployment) the dependencies as `name:slot` with their group (system, local, user) and flags. |
| `ServerCheck` | Compares the server with the SBOM (version, and for an installation the deployments of the disk), and returns warnings, never errors. |
| `ModulesReport` | The lines printed by the CLI, one by deployment, the modules after them when verbose. |

Everything it does on the server is a read.

## Scan pipeline

```mermaid
flowchart TD
    A[Input: SBOM, .gz, directory, bootable JAR] --> B[SbomReader: components]
    B --> U[OSV.dev<br/>exact package + version]
    U --> N{OSV found nothing<br/>and artifact mapped?}
    N -->|yes, --nvd-fallback| NVD[NVD by CPE and version]
    N -->|no| SUP
    NVD --> SUP[Apply WildFly suppressions]
    SUP --> COR[VulnerabilityCorrelator:<br/>merge into one record per CVE]
    COR --> JVM[JVM: Temurin VDR or Red Hat VEX]
    JVM --> X[KEV + EPSS enrichment]
    X --> W[SbomEnricher: write enriched CycloneDX]
    X --> T[FindingsTable]
```

`CveScanner.scan(ScannedSbom)` runs these steps in order:

1. **Read.** `SbomReader` flattens the nested components, recording for each the component it is nested in
   (`SbomComponent.shadedIn`, shown as `SHADED IN` in the table), who ships it (`SbomComponent.owner`: server,
   application, see the specification, section 2.5), and completes missing group, name and version from the purl.
2. **OSV lookup.** One batch query for all distinct packages, then one request per distinct
   vulnerability for its details.
3. **NVD fallback (optional).** Components OSV reported nothing for, whose artifact is in the CPE
   mapping, are looked up in NVD by CPE.
4. **Suppressions.** The WildFly triage rules, applied to OSV and NVD findings of the components that are not owned by
   an application.
5. **Correlate.** `VulnerabilityCorrelator` merges everything into one `VulnerabilityRecord` per CVE.
6. **JVM (optional).** The OpenJDK vulnerabilities of the JVM of the options, from the Temurin VDR (the Red Hat VEX
   documents of the package for a Red Hat build of OpenJDK), merged by CVE id
   into the records of step 5 and recorded as a `platform` component, see [jvm.md](jvm.md).
7. **Enrich with exploit data (optional).** CISA KEV and EPSS, each one only when enabled, for the CVE ids found.
8. **Write.** The CycloneDX `vulnerabilities` array replaces the one in the document, and the scanner is recorded in
   `metadata.tools`.

## Design decisions

**OSV is the primary source.** OSV matches the exact ecosystem, package name and version and evaluates the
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
| `kev` | CISA KEV catalog, reduced | 24 hours |
| `epss` | EPSS score per CVE (a CVE with no score is cached as empty) | 24 hours |
| `nvd` | NVD answer per CPE name | 24 hours |
| `suppressions` | Last suppressions document fetched from a URL | refreshed every scan |

The expiry of the OSV query is `--cache-max-age` (24 hours), the vulnerability documents being kept 7 times longer as
they rarely change. An expired entry is downloaded again, and falls back to the stale copy, with a warning, when the service
cannot be reached (`CachedFetch` for the single documents, `OsvClient` for the batches). An empty OSV answer expires like
any other, so a package without advisory is asked again the next day.

## Concurrency

`ParallelLookups` runs independent lookups (OSV vulnerability details) on a
fixed pool of `--workers` threads (default 20). A lookup that fails is logged and left out. NVD is queried
sequentially, one request at a time, to respect its rate limit.

A service may answer HTTP 429, or 403, when it receives too many requests. `JdkJsonHttpClient` retries such a request up
to 5 times, honouring `Retry-After` or backing off exponentially, and `LookupException.isThrottled()` identifies it.
`ParallelLookups` groups the lookups that are still refused in a single warning, instead of one line per key, so an
incomplete result is not mistaken for a clean one.

## Output

`SbomEnricher` keeps the input document as is (spec version, metadata, components, dependencies) and sets its
`vulnerabilities` array. Each vulnerability has the CVE id, source, references, ratings, CWEs, description, advisories,
the affected components with their fixed version, and properties for the exploit data and the
detection method. The output is CycloneDX JSON only.
