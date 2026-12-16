# Specification

This document specifies what `wildfly-antenna` reports, and from which source. How the code is organised is in
[architecture.md](architecture.md). How to run it is in [cli.md](cli.md).

## 1. Scope

**Input.** A CycloneDX SBOM of a WildFly distribution. It can be given as:

| Input | How it is read |
|---|---|
| SBOM file | Read as JSON. |
| Compressed SBOM | Gzip is detected by the magic bytes, or by a `.gz` name. |
| Installation directory | `sbom.cdx.json`, else `sbom.cdx.json.gz`, at the root of the directory. The deployments of `standalone/deployments` and of the content repository are scanned too (see [2.6](#26-deployments-of-an-installation)). |
| Bootable JAR | Detected by the zip magic bytes. `META-INF/sbom/sbom.cdx.json`, else `META-INF/sbom/sbom.cdx.json.gz`. |

A bootable JAR without one of these two entries is an error. Other `META-INF/sbom/*.cdx.json` entries (Glow embeds
deployment SBOMs there) are not used. The scanner does not extract an SBOM from a container image or a WAR.

**Channel manifests.** Instead of an SBOM, the input can be WildFly channel manifests, given by their Maven
coordinates `groupId:artifactId[:version]` (`--manifest`). A missing version is the latest final version, never an
Alpha, Beta, CR or SNAPSHOT. The manifest artifacts are resolved from Maven, and the manifests they `requires` are
scanned too (`org.wildfly.channels:wildfly` requires `org.wildfly.channels:wildfly-ee`). Each stream with a fixed version
is scanned as a `pkg:maven` component; a stream selecting its version with a pattern is skipped, and a stream provided by
several manifests with the same version is scanned once. The scan uses OSV.dev (and the NVD fallback, the KEV and EPSS enrichment if enabled) and the WildFly
suppressions. The manifest only lists the versions WildFly manages: a finding means the
version is vulnerable, not that the vulnerable code is reachable.

**Output.** The input document with its `vulnerabilities` array replaced (see section 5), plus a findings table on the
console. A manifest scan writes no document, only the findings table.

**Scanned components.** Maven components (`pkg:maven`) and npm components (`pkg:npm`). Components of any other type
(`pkg:generic`, for example) are not looked up.

### Shaded components

Detecting **shaded and nested components** is a central point of the scanner. A distribution contains the same library
in several places: as a module of its own, and as a copy bundled into another component. Client JARs (`jboss-client`,
`jboss-cli-client`) embed their dependencies, and the web console (`hal-console`) embeds npm packages. In a CycloneDX
SBOM these copies are components nested under the component that embeds them, often with the same purl as the top level
one, and with a `bom-ref` made unique by a `#N` suffix.

- Every nested component, at any depth, is scanned, so a vulnerable copy is never hidden by a fixed or a different top
  level one.
- Each component records the component it is nested in (`SbomComponent.shadedIn`). A top level component has none.
- The findings table lists a shaded copy as **its own row**, with the enclosing component in the `SHADED IN` column.
  A shaded copy is never merged with the top level one: updating the top level library leaves the copy vulnerable, so
  both must be fixed, the copy by rebuilding or updating the component that embeds it.
- The summary counts a package once (name and version), whatever the number of copies, shaded or not.
- The enriched SBOM is not affected: a vulnerability is attached to the `bom-ref` of the component, so each copy keeps
  its own findings.

A manifest scan has no shaded components, as a stream is a single artifact.

## 2. Detection

### 2.1 Source of information

1. **OSV.dev** (primary). `https://api.osv.dev`.
2. **NVD CVE API 2.0** (fallback, only with `--nvd-fallback`). `https://services.nvd.nist.gov/rest/json/cves/2.0`.
3. **Temurin VDR** (the JVM, see [jvm.md](jvm.md)). `https://github.com/adoptium/temurin-vdr-generator`. A Red Hat
   build of OpenJDK uses the Red Hat VEX documents of its package instead.
4. **WildFly suppression rules** (filter). By default
   `https://raw.githubusercontent.com/wildfly-security/wildfly-sca-scanner/main/suppressions/suppressions.yaml`.

### 2.2 Strategy

```mermaid
flowchart TD
    A[Component] --> B[OSV: ecosystem + group:artifact + version]
    B --> C{OSV hits?}
    C -->|yes| F[Findings]
    C -->|no| D{--nvd-fallback and<br/>artifact in CPE mapping<br/>and version CPE-safe?}
    D -->|yes| E[NVD: cpeName query]
    D -->|no| G[No finding]
    E --> F2[Findings, lower confidence]
    F --> R[Apply WildFly suppressions]
    F2 --> R
```

**Step 1: OSV, primary.**

- A Maven component is queried by ecosystem `Maven`, name `groupId:artifactId` and version. An npm component is queried by purl.
- Queries are sent in batches of 500. The details of each distinct vulnerability are then fetched once.
- OSV evaluates the affected ranges, so a finding is a statement that this exact version is affected.
- The primary id of a finding is the first CVE among the aliases. If there is none, it is the OSV id (a GHSA, for
  example), and the finding has no exploit data.
- **Fixed in:** from the `affected[].ranges` fixed events, the oldest fix newer than the component version.

**Step 2: exploit enrichment.** See section 3.3.

**Step 3: NVD, controlled fallback.** A component is queried in NVD only when **all** of these hold:

- the option `--nvd-fallback` is given;
- OSV returned zero vulnerabilities for it;
- its `groupId:artifactId` is in the CPE mapping (section 2.3);
- its version is CPE-safe. A `.Final`, `.GA` or `.Release` suffix is dropped.

The query is
`cpeName=cpe:2.3:a:<vendor>:<product>:<version>:*:*:*:*:*:*:*` with `noRejected`. `cpeName` makes NVD evaluate the
version ranges. The parameter `virtualMatchString` was rejected because it returns CVEs that do not apply to the
version, and `isVulnerable` is not accepted by the API.

Requests are sequential, at least 6.5 s apart, or 0.7 s apart when the environment variable `NVD_API_KEY` is set. The
key is never taken from an option or a file.

NVD findings are **lower confidence**: the record is marked as CPE matched, the vulnerability carries the property
`wildfly-antenna:detection = nvd-cpe-match`, and the findings table adds a "Lower confidence" line. They are
subject to suppressions like OSV findings.

**Step 4: suppressions.** See section 2.4.

### 2.3 The CPE mapping

NVD identifies software by CPE, not by Maven coordinates, and one CPE can cover several artifacts. The fallback therefore
uses a **curated mapping** from `groupId:artifactId` to `vendor:product`. It is not guessed from the artifact name.

How an entry is established:

- **The product exists in NVD.** The `vendor:product` is looked up in the NVD CPE dictionary, and must be there and not
  deprecated. For instance `apache:activemq_artemis` is deprecated and has no version, `apache:artemis` is the one in
  use.
- **The artifact is versioned like the product.** The version of the artifact is the version asked to NVD, so it must be
  the version of the product. This is checked on the artifacts of the WildFly manifests, not given by any data source.
- **A published link between the artifact and the CPE is not required, and rarely exists.** The
  [`purl2cpe`](https://github.com/scanoss/purl2cpe) database, which links package URLs to CPEs, was consulted. It has a
  row for 24 of the 312 entries measured and agrees with the mapping for 23 of them. It has no row for any
  `org.jboss.resteasy` artifact, for instance. Most entries are therefore a judgement made from the dictionary and from
  the versions, not a copy of a source.
- **A CPE is only a candidate.** NVD answering for a CPE does not prove that its CVEs concern a given artifact. The
  findings obtained this way are marked as lower confidence.

The bundled file is `core/src/main/resources/cpe-mappings.yaml`, 326 entries in `mappings`, built from the streams of
the `org.wildfly.channels:wildfly` and `wildfly-ee` 42.0.1.Final manifests and from the bootable server SBOM. Most of
the 804 streams have no entry, because NVD has no CPE for them (the `jakarta.*` APIs, Micrometer, JBoss Logging,
Narayana and others), or because their version is not the one of the product. OSV.dev still scans them.

The format:

```yaml
mappings:
  "org.apache.kafka:kafka-clients": "apache:kafka"
  "org.jboss.resteasy:resteasy-core": "redhat:resteasy"
notMapped:
  "org.jboss.resteasy:resteasy-tracing-api": "own version (2.0.2.Final), not a RESTEasy version"
toCheck:
  "com.example:library": "vendor:product, other:product"
```

- **`notMapped` and `toCheck` are ignored by the scanner.** They record decisions for the
  [CPE mapping tool](cpe-mapping-tool.md): `notMapped` is an artifact looked at and not mapped, with the
  reason, `toCheck` an artifact the tool found in an SBOM that nobody has decided about, with the products of the NVD
  dictionary whose name looks alike. Each section is sorted by `groupId`, then `artifactId`, and an artifact is in one
  section only (the loader rejects the file otherwise).
- **Every key is an actual `groupId:artifactId`. A wildcard is rejected.** An artifact that joins a project later with
  a version of its own would otherwise be looked up with the wrong version. `resteasy-tracing-api` is versioned
  `2.0.2.Final` while the other RESTEasy artifacts are `7.0.6.Final`: a wildcard produced 7 false findings. An artifact
  that is not listed is simply not asked to NVD.
- **A value may end with a target software: `"vendor:product:java"`.** The query is then
  `cpe:2.3:a:vendor:product:VERSION:*:*:*:*:java:*:*`, and NVD ignores the entries that name another language. It is
  used for `io.grpc:grpc-api` (`grpc:grpc:java`): `grpc:grpc` is shared by the C core, Go, Node.js and Java. With
  grpc 1.70.0, the query without the target returns CVE-2026-33186, which is a gRPC-Go CVE; with `java` it returns
  nothing. NVD has 106 `java` CPEs for `grpc:grpc`, but no CVE configuration names one.
- `--cpe-mappings FILE|URL` replaces the bundled mapping. An unreachable URL falls back to the bundled one. An invalid
  local file is an error.

### 2.4 Suppression policy

The WildFly team triages the findings of the community scanner and records the CVEs that do not apply in
`suppressions.yaml`. The scanner applies these decisions.

- Only rules of type `cve-triage` are used. The `cpe-correction` rules (31 at the time of writing) are ignored, since
  findings are not matched by CPE.
- A rule matches a component through a regular expression on its `package-url` or its `file-path`, and lists the CVEs it
  suppresses. A rule whose `until` date has passed is ignored.
- Rules are applied to OSV and NVD findings. A suppressed finding is removed, not marked.
- Source: `--suppressions FILE|URL`, default the WildFly URL. `--no-suppressions` disables them.
- Failure: an unreachable URL is not fatal. The last fetched copy from the cache is used, or nothing, with a warning. An
  invalid local file given by the user is an error.
- Not covered: the npm components bundled in the distribution have no rule in the WildFly file.
- Rules are the triage of the WildFly team about the **server**. They are never applied to a component owned by an
  application (see [ownership](#25-ownership-server-and-application)): a vulnerable library of a deployment is reported
  whatever the rules say.

### 2.5 Ownership: server and application

A vulnerable component is fixed by a different person depending on who ships it. `SbomReader` gives each component an
owner (`SbomComponent.owner`), from the graph of the SBOM. The SBOM is the one of a bootable JAR, which packages a
server and an application, or the one of an installation to which the deployments were added (section 2.6):

| Owner | Which components | Who fixes a vulnerability |
|-------|------------------|---------------------------|
| Server | Listed in the `provides` of a `framework` component, and the components nested in them. Named after the framework (`WildFly 41.0.1.Final`). | Whoever updates the server (or its channel). A vulnerable server component cannot be patched alone. |
| Application | An `application` component (a deployment, named `group:name`) and the components nested in it. When the SBOM has a framework, also the other components packaged with it, named after the bootable JAR. | The developers of the application, by upgrading the dependency and rebuilding. |
| JVM | The scanned JVM. | Whoever updates the JDK the server runs on. |
| Unknown | Everything else. | The SBOM does not tell. |

- With no framework providing components (the SBOM of a server alone, an EAP SBOM without framework, a manifest, an
  installation), only a deployment has a known owner, and the other components keep the unknown owner: the findings of
  the server are not grouped. The components packaged with the server are the application only when a framework
  provides components, as in a bootable JAR.
- With no framework providing components and no deployment, no component has a known owner and the table has no
  `OWNER` column.
- The same library shipped by the server and by the application is two findings: they are not fixed by the same person.
- The suppressions are never applied to an application component (see section 2.4).

### 2.6 Deployments of an installation

When the input is a directory, the deployments of the installation are added to its SBOM before it is read, each one as
an `application` component, so that section 2.5 applies to them. It is not a complete SBOM of the deployments, only
what is needed to look for vulnerabilities, and no Maven repository is used.

- **Where.** `standalone/deployments`: archives (`.war`, `.ear`, `.jar`, `.rar`, `.sar`), packed or exploded, the marker
  files (`*.deployed`) and the hidden files are ignored. The content repository `standalone/data/content/xx/yyyy/content`:
  an entry is a deployment when it is a directory or a zip archive, anything else (a file of a deployment overlay) is
  ignored. Its name is the one of the deployment of `standalone*.xml` whose `content` has that `sha1` (the two
  directories of the path are the hash), else `content:<hash>`. Only standalone mode is covered.
- **Libraries.** The archives nested in a deployment (`WEB-INF/lib`, the modules of an EAR, up to 5 levels, 20000
  archives) are read in a stream, never extracted. A library is identified by the
  `META-INF/maven/<groupId>/<artifactId>/pom.properties` of its jar. The deployment itself is not a library.
- **Shaded jars.** A jar with several descriptors is a shaded jar. Its own library is the only one, or the one the name of
  the jar is built from (`artifactId` or `artifactId-...`) when unambiguous, and the others are nested in it. When it
  cannot be told, the libraries are listed without a parent.
- **Jars without descriptor** cannot be identified: they are reported by a warning, with their location, and are not
  looked up.
- Each library is its own component, named after the deployment and its location, so the same library in two deployments,
  or in a deployment and in the server, is two findings.
- A deployment that cannot be read is a warning, the others are scanned.
- Only `scan` adds the deployments. `diff` reads the SBOM of an installation as it is, without its deployments.
- The scan result lists the names of the deployments (`ScanResult.deployments`), printed after the Jakarta EE platform. For
  a bootable JAR they are named `group:name`, as in its SBOM.

## 3. Rules common to all sources

### 3.1 Correlation

`VulnerabilityCorrelator` merges the findings of all sources into one record per CVE id. The record is created by the
first source that reports the CVE (OSV, then NVD) and keeps its description and references. Every
component that source or a later one reports is added to `affects`. A CVE that affects no component is not written (the Python scanner writes it, the Java scanner does not).

### 3.2 Severity

Ratings (score, vector and method) come from OSV, and from NVD for the fallback. The severity shown in the table is the most severe of the
ratings of the record.

### 3.3 Exploit enrichment

For the CVE ids found. Both sources are **disabled by default** and independent:
`--kev` enables CISA KEV, `--epss` enables FIRST EPSS.

| Source | Data | Request |
|---|---|---|
| CISA KEV | In the catalog, date added, due date, ransomware use | The whole catalog (about 1.9 MB) once, reduced |
| FIRST EPSS | Score, percentile, date | Batches of up to 100 CVEs |

Only ids starting with `CVE-` are looked up. The data never adds or removes a finding. It is written as properties
(section 5) and as the EPSS (%) and KEV columns of the findings table. Each column appears only when its option is on and
its data was found.

### 3.4 Failure behaviour

| Failure | Behaviour |
|---|---|
| OSV batch or details request fails | Stale cache copy, else that lookup is skipped, with a warning. |
| A service throttles the client (HTTP 403 or 429) | The request is retried up to 5 times, waiting for `Retry-After` or with an exponential backoff (1 s, 2 s, 4 s, 8 s). The lookups still refused are reported by **one** warning telling that the results are incomplete. The answers already obtained are cached, so running the scan again completes them. |
| KEV, EPSS or NVD unreachable | Stale cache copy, else nothing, with a warning. |
| Temurin VDR unreachable | Stale cache copy, else the JVM is reported as not scanned, with a warning, never as clean. |
| Red Hat security data unreachable, for a Red Hat JVM | The JVM is reported as not scanned, with a warning, never as clean. VEX documents that cannot be read are warned about, the result is incomplete. |
| Suppressions URL unreachable | Last cached copy, else none, with a warning. |
| Local file given by the user missing or invalid | Error. |

A failed lookup can therefore hide findings: it is logged, and the scan still succeeds.

## 4. Cache

Under `--cache-dir` (default `~/.wildfly-antenna-cache`). `--no-cache` disables it.

| Bucket | Content | Expiry |
|---|---|---|
| `osv` | OSV advisory ids per package and version | `--cache-max-age` (24 hours), stale copy used on failure |
| `osv_vuln` | OSV advisory documents | 7 times `--cache-max-age`, stale copy used on failure |
| `kev`, `epss`, `nvd` | Exploit data, NVD answers | 24 hours, stale copy used on failure |
| `openjdk_vdr` | The Temurin VDR, reduced | keyed by release, the latest release is looked up again after 24 hours |
| `openjdk_releases` | The Adoptium list of the Temurin versions of a feature release (17 and later) | `--cache-max-age`, stale copy used on failure |
| `openjdk_vex` | The Red Hat VEX documents of OpenJDK, reduced to the streams 21 and later | 7 times `--cache-max-age`, stale copy used on failure |
| `suppressions` | Rules fetched from a URL | refetched each scan, last copy as fallback |

Expiry is by file modification time.

## 5. Output

CycloneDX JSON, the enriched SBOM, written only on request (`--enriched-sbom` or `--output`). The spec version of the
input is kept, with a minimum of 1.4. The input document is otherwise unchanged. The scanner is added to
`metadata.tools.components`.

Each entry of `vulnerabilities`:

| Field | Content |
|---|---|
| `bom-ref` | `vuln-<id>` |
| `id`, `source` | The primary id, and the source it comes from |
| `references` | Links |
| `ratings`, `cwes` | CVSS ratings, and CWE numbers |
| `description`, `detail` | |
| `published`, `updated` | |
| `affects` | The components, each with its fixed version |
| `properties` | Below |

Properties:

| Property | Value |
|---|---|
| `wildfly-antenna:cisa-kev` | `true` when in KEV |
| `wildfly-antenna:cisa-kev:date-added`, `:due-date`, `:ransomware-use` | KEV details |
| `wildfly-antenna:epss:score`, `:percentile`, `:date` | EPSS details |
| `wildfly-antenna:detection` | `nvd-cpe-match`, for fallback findings only |

The console table has the columns `COMPONENT VERSION [SHADED IN] [OWNER] CVE SEVERITY [EPSS KEV] FIXED IN`. `EPSS`
appears when `--epss` found scores, `KEV` when `--kev` found known exploited CVEs. `SHADED IN` appears when a vulnerable component is nested in another one (shaded or bundled into
it, for example the libraries embedded in a client JAR): it names the enclosing component, `-` for a component of the top
level. A component present at the top level and nested elsewhere is two rows, as fixing one does not fix the other. A
component present several times at the same place is one row. Cells are truncated to `--width`: the component and the
`SHADED IN` cells keep the end of their name, the others their beginning.

When the SBOM has an application (section 2.5) the table gets an `OWNER` column (`application`, `server`, `runtime`, `-`
when the SBOM does not tell), after `SHADED IN`. The rows are sorted by owner, the application first as it is the part the
user can act on, and `SHADED IN` still names the deployment a library is nested in. After the summary, one line by owner
gives its packages, vulnerabilities, how many have a fixed version, and how its findings are fixed:

```
Application (org.acme:shop): 1 package, 1 vulnerability, 1 with a fixed version; fixed by upgrading these dependencies in the application.
Server (WildFly 41.0.1.Final): 10 packages, 21 vulnerabilities, 18 with a fixed version; fixed by updating the server.
```

For such an SBOM the enriched document also records, on each vulnerable component, the properties
`wildfly-antenna:owner-type` (`server`, `application`, `runtime`) and `wildfly-antenna:owner`, and on each
vulnerability the CycloneDX `recommendation`, one sentence by owner (`Application (org.acme:shop): upgrade
org.apache.commons:commons-text 1.9 to 1.10.0, then rebuild the application.`, `Server (WildFly 41.0.1.Final): update
the server.`).

## 6. Known limitations

- **A new vulnerability can be missed for up to 24 hours.** The OSV answers are cached for `--cache-max-age`
  (24 hours). Use `--no-cache` to see a vulnerability published after the last scan sooner. The advisory documents
  are kept 7 times longer: an advisory edited in between is seen after that delay.
- **The NVD fallback is slow without an API key.** At 6.5 s per request, a cold scan of 63 lookups (the
  `org.wildfly.channels:wildfly` manifest) takes about seven minutes. With a key, 45 lookups took about 35 s. The answers are
  cached for 24 hours.
- **The CPE mapping is curated and incomplete.** An artifact absent from it is never queried in NVD. The bundled
  mapping is updated for each WildFly release (see the README, "TODO tasks").
- **On the WildFly bootable JAR, the fallback adds nothing so far.** With the earlier, smaller mapping, 48 components
  were queried, 47 returned nothing, and the one finding was suppressed by a WildFly rule. The result remained 7 CVEs,
  as with OSV alone. This was not measured again with the 312-entry mapping.
- **Ecosystems.** Only Maven and npm components are looked up.
- **No suppression for the bundled npm components.**
- **Completeness of OSV** against a CPE-based tool (OWASP Dependency-Check) has not been measured.
- **Maven plugin.** `wildfly-maven-plugin` scans during the build when `securityScan` (property
  `wildfly.security.scan`) is set, disabled by default. `securityScanKev` (`wildfly.security.scan.kev`) and
  `securityScanEpss` (`wildfly.security.scan.epss`) enable the KEV and EPSS enrichment, both disabled by default. The
  other settings are fixed (default cache, WildFly suppressions) and the NVD fallback is not exposed.

## 7. Reference results

| SBOM | Components | Result |
|---|---|---|
| WildFly | not recorded | 7 CVEs |
| WildFly bootable JAR | 1187 | 7 CVEs on 6 components, with or without the NVD fallback |
| Manifest `org.wildfly.channels:wildfly:42.0.1.Final` (+ `wildfly-ee`) | 804 streams (136 + 669, one in both) | 3 CVEs on 2 streams |
