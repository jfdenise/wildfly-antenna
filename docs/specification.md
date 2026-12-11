# Specification

This document specifies what `wildfly-antenna` reports, and from which source. How the code is organised is in
[architecture.md](architecture.md). How to run it is in [cli.md](cli.md).

The specification is organised around one distinction: a component is **upstream** or **downstream**. The two are
scanned with different sources and different strategies, and the sections below keep them apart.

## 1. Scope

**Input.** A CycloneDX SBOM of a WildFly or JBoss EAP distribution. It can be given as:

| Input | How it is read |
|---|---|
| SBOM file | Read as JSON. |
| Compressed SBOM | Gzip is detected by the magic bytes, or by a `.gz` name. |
| Installation directory | `sbom.cdx.json`, else `sbom.cdx.json.gz`, at the root of the directory. |
| Bootable JAR | Detected by the zip magic bytes. `META-INF/sbom/sbom.cdx.json`, else `META-INF/sbom/sbom.cdx.json.gz`. |

A bootable JAR without one of these two entries is an error. Other `META-INF/sbom/*.cdx.json` entries (Glow embeds
deployment SBOMs there) are not used. The scanner does not extract an SBOM from a container image or a WAR.

**Channel manifests.** Instead of an SBOM, the input can be WildFly channel manifests, given by their Maven
coordinates `groupId:artifactId[:version]` (`--manifest`). A missing version is the latest final version, never an
Alpha, Beta, CR or SNAPSHOT. The manifest artifacts are resolved from Maven, and the manifests they `requires` are
scanned too (`org.wildfly.channels:wildfly` requires `org.wildfly.channels:wildfly-ee`). Each stream with a fixed version
is scanned as a `pkg:maven` component; a stream selecting its version with a pattern is skipped, and a stream provided by
several manifests with the same version is scanned once. A manifest declares no product CPE, so every component is
upstream: the scan uses OSV.dev (and the NVD fallback, the KEV and EPSS enrichment if enabled) and the WildFly
suppressions, never Red Hat security data. The manifest only lists the versions WildFly manages: a finding means the
version is vulnerable, not that the vulnerable code is reachable.

**Output.** The input document with its `vulnerabilities` array replaced (see section 7), plus a findings table on the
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

## 2. Upstream and downstream

### 2.1 Classification

The classification is made **per component**. A component is **downstream** when any of these holds:

- it carries its own CPE starting with `cpe:/a:redhat:`;
- its version or purl contains a Red Hat qualifier, matching `[.-]redhat-\d+` (for example `1.2.3.redhat-00004`).

Every other component is **upstream**.

A downstream component is attributed a **product CPE**, taken from the SBOM: the CPE of the root component, and the
CPEs of the components of type `framework`. When the product has several layers, the `microprofile` layer is chosen if
the component location contains the layer prefix and the product name contains `xp` or `microprofile`.

The option `--cpe` overrides the product CPE. Upstream components never receive it, and are not looked up in Red Hat
data.

### 2.2 Overview

| | Upstream | Downstream |
|---|---|---|
| Typical SBOM | WildFly, community libraries | JBoss EAP, Red Hat built libraries |
| Primary source | OSV.dev | OSV.dev, then Red Hat as authority |
| Secondary source | NVD by CPE (opt-in fallback) | Red Hat Hydra and CSAF VEX |
| Who decides whether a CVE applies | OSV, on package and version ranges | Red Hat, through its VEX assessment |
| Suppressions | WildFly rules, if the whole SBOM is upstream | Never |
| Fixed version | From OSV fixed events | From the VEX fix for components Red Hat tracks, else OSV |
| Analysis in output | None | VEX state mapped to a CycloneDX analysis |
| Confidence | High from OSV, lower from NVD | High |

The sections 3 and 4 detail each side. Section 5 gives the rules that cut across both.

## 3. Upstream

### 3.1 Source of information

1. **OSV.dev** (primary). `https://api.osv.dev`.
2. **NVD CVE API 2.0** (fallback, only with `--nvd-fallback`). `https://services.nvd.nist.gov/rest/json/cves/2.0`.
3. **WildFly suppression rules** (filter). By default
   `https://raw.githubusercontent.com/wildfly-security/wildfly-sca-scanner/main/suppressions/suppressions.yaml`.

### 3.2 Strategy

```mermaid
flowchart TD
    A[Upstream component] --> B[OSV: ecosystem + group:artifact + version]
    B --> C{OSV hits?}
    C -->|yes| F[Findings]
    C -->|no| D{--nvd-fallback and<br/>artifact in CPE mapping<br/>and version CPE-safe?}
    D -->|yes| E[NVD: cpeName query]
    D -->|no| G[No finding]
    E --> F2[Findings, lower confidence]
    F --> S{SBOM entirely upstream?}
    F2 --> S
    S -->|yes| R[Apply WildFly suppressions]
    S -->|no| K[Keep]
```

**Step 1: OSV, primary.**

- A Maven component is queried by ecosystem `Maven`, name `groupId:artifactId` and version. A Red Hat qualifier, if
  present, is stripped. An npm component is queried by purl.
- Queries are sent in batches of 500. The details of each distinct vulnerability are then fetched once.
- OSV evaluates the affected ranges, so a finding is a statement that this exact version is affected.
- The primary id of a finding is the first CVE among the aliases. If there is none, it is the OSV id (a GHSA, for
  example), and the finding has no exploit data.
- **Fixed in:** from the `affected[].ranges` fixed events, the oldest fix newer than the component version.

**Step 2: exploit enrichment.** See section 5.3.

**Step 3: NVD, controlled fallback.** A component is queried in NVD only when **all** of these hold:

- the option `--nvd-fallback` is given;
- the component is upstream;
- OSV returned zero vulnerabilities for it;
- its `groupId:artifactId` is in the CPE mapping (section 3.3);
- its version is CPE-safe and has no Red Hat qualifier. A `.Final`, `.GA` or `.Release` suffix is dropped.

The query is
`cpeName=cpe:2.3:a:<vendor>:<product>:<version>:*:*:*:*:*:*:*` with `noRejected`. `cpeName` makes NVD evaluate the
version ranges. The parameter `virtualMatchString` was rejected because it returns CVEs that do not apply to the
version, and `isVulnerable` is not accepted by the API.

Requests are sequential, at least 6.5 s apart, or 0.7 s apart when the environment variable `NVD_API_KEY` is set. The
key is never taken from an option or a file.

NVD findings are **lower confidence**: the record is marked as CPE matched, the vulnerability carries the property
`wildfly-antenna:detection = nvd-cpe-match`, and the findings table adds a "Lower confidence" line. They are
subject to suppressions like OSV findings.

**Step 4: suppressions.** See section 3.4.

### 3.3 The CPE mapping

NVD identifies software by CPE, not by Maven coordinates, and one CPE can cover several artifacts. The fallback therefore
uses a **curated mapping** from `groupId:artifactId` to `vendor:product`, seeded from the `purl2cpe` data and verified
against NVD. It is not guessed from the artifact name.

- The bundled file is `core/src/main/resources/cpe-mappings.yaml`, about 55 entries:

  ```yaml
  mappings:
    "org.apache.kafka:kafka-clients": "apache:kafka"
    "org.jboss.resteasy:resteasy-core": "redhat:resteasy"
  ```
- A trailing `*` is a prefix. The longest prefix wins, and an exact entry wins over a prefix.
- Artifacts that are versioned independently of their project are listed one by one. `resteasy-tracing-api` is versioned
  `2.0.2.Final` while the others are `7.0.6.Final`: a wildcard produced 7 false findings.
- `--cpe-mappings FILE|URL` replaces the bundled mapping. An unreachable URL falls back to the bundled one. An invalid
  local file is an error.

### 3.4 Suppression policy (WildFly only)

The WildFly team triages the findings of the community scanner and records the CVEs that do not apply in
`suppressions.yaml`. The scanner applies these decisions.

- **Applies to WildFly only.** The decision is taken per SBOM. If any component is downstream, the SBOM is treated as
  JBoss EAP: no rule is applied, and the rules are not even fetched.
- Only rules of type `cve-triage` are used. The `cpe-correction` rules (31 at the time of writing) are ignored, since
  findings are not matched by CPE.
- A rule matches a component through a regular expression on its `package-url` or its `file-path`, and lists the CVEs it
  suppresses. A rule whose `until` date has passed is ignored.
- Rules are applied to OSV and NVD findings. A suppressed finding is removed, not marked.
- Source: `--suppressions FILE|URL`, default the WildFly URL. `--no-suppressions` disables them.
- Failure: an unreachable URL is not fatal. The last fetched copy from the cache is used, or nothing, with a warning. An
  invalid local file given by the user is an error.
- Not covered: the npm components bundled in the distribution have no rule in the WildFly file.

## 4. Downstream

### 4.1 Source of information

1. **OSV.dev**, as for upstream, so that Red Hat built components are not missed.
2. **Red Hat Security Data API (Hydra)**. `cve.json?package=<artifact>` lists the CVEs Red Hat tracks for a package
   name.
3. **Red Hat CSAF VEX**. `https://security.access.redhat.com/data/csaf/v2/vex-feed/<year>/<cve>.json`, one document per
   CVE, with the state of the CVE per product.

### 4.2 Strategy

OSV compares a version against upstream ranges. For a Red Hat build that is unreliable: Red Hat backports a fix into
the version it ships, so OSV can report a CVE that is already fixed. Red Hat is the authority for its own builds, and
the strategy is to **let Red Hat settle or add to what OSV found**.

```mermaid
flowchart TD
    A[Downstream component] --> B[OSV findings]
    A --> C[Red Hat package search<br/>by artifact name]
    C --> D[CSAF VEX per CVE]
    D --> E{VEX entry for this<br/>product and component?}
    E -->|no| F[Ignore]
    E -->|yes| G[State, advisory, fix]
    B --> H{Every VEX entry says<br/>fixed or not affected?}
    G --> H
    H -->|yes| I[OSV finding dropped,<br/>VEX recorded as resolved / not_affected]
    H -->|no| J[Finding kept, VEX analysis attached]
    G --> K[CVE Red Hat tracks that OSV missed:<br/>added with its advisories]
```

1. **OSV** findings are collected as for upstream (section 3.2, step 1).
2. **Red Hat package search.** For every distinct artifact name among the downstream components, the CVEs Red Hat lists
   for the package are collected.
3. **VEX.** For every such CVE, the VEX document is fetched. Its entries are filtered:
   - the document must target the component: the component name is compared with the packages of the document,
     case-insensitively, with `-` and `_` treated alike, and ignoring the prefixes `eap8-`, `eap7-`, `eap-` and `jboss-`;
   - the entries of the **product** (the CPE of section 2.1) that name the component are selected. An entry belongs to
     the product if it is about the same stream (`...:8.1`, with or without a platform suffix such as `::el9`) or about
     the bare major version (`...:8`, used by some older documents). The entries of another stream (`...:8.0`,
     `...:8.10`, `...:7.4`) do not apply to an `...:8.1` product. A document that does not list the stream of the
     product is ignored.
4. **Settling.** An OSV finding on a downstream component is **dropped** when the VEX entries say only *fixed* or
   *not affected* (the finding is "settled"). If the VEX says anything else, or says nothing about the component, the
   OSV finding is kept.
5. **Adding.** A CVE that Red Hat tracks for a component, and that OSV did not report, is added, with the Red Hat
   advisories (RHSA).

### 4.3 VEX states and the analysis

| VEX state | CycloneDX analysis |
|---|---|
| fixed | state `resolved` |
| not affected | state `not_affected`, justification `code_not_reachable` |
| fix deferred, will not fix | state `in_triage`, justification `requires_configuration` |
| under investigation, out of support scope, affected, other | state `in_triage` |

When one CVE has several components with different states, the analysis of the vulnerability keeps the most relevant
one: `in_triage` over `resolved` over `not_affected`. A CVE is therefore never reported as resolved while a component
is still in triage.

**Fixed in.** The oldest fixed version newer than the component version. If every fix is older than the component, the
latest fix (the component already contains a backport).

### 4.4 Suppressions

None. The WildFly triage rules are never applied to a downstream SBOM, nor fetched.

## 5. Rules common to both

### 5.1 Correlation

`VulnerabilityCorrelator` merges the findings of all sources into one record per CVE id. The record is created by the
first source that reports the CVE (OSV, then NVD, then Red Hat) and keeps its description and references. Every
component that source or a later one reports is added to `affects`, and Red Hat adds its advisories, its ratings and its
analysis. A CVE that affects no component is not written (the Python scanner writes it, the Java scanner does not).

### 5.2 Severity

Ratings (score, vector and method) come from OSV, from NVD for the fallback, and from Red Hat. When Red Hat tracks the
CVE for a downstream component, its ratings are placed first. The severity shown in the table is the most severe of the
ratings of the record.

### 5.3 Exploit enrichment

For both upstream and downstream, for the CVE ids found. Both sources are **disabled by default** and independent:
`--kev` enables CISA KEV, `--epss` enables FIRST EPSS.

| Source | Data | Request |
|---|---|---|
| CISA KEV | In the catalog, date added, due date, ransomware use | The whole catalog (about 1.9 MB) once, reduced |
| FIRST EPSS | Score, percentile, date | Batches of up to 100 CVEs |

Only ids starting with `CVE-` are looked up. The data never adds or removes a finding. It is written as properties
(section 7) and as the EPSS (%) and KEV columns of the findings table. Each column appears only when its option is on and
its data was found.

### 5.4 Failure behaviour

| Failure | Behaviour |
|---|---|
| OSV batch or details request fails | Stale cache copy, else that lookup is skipped, with a warning. |
| Red Hat package search or VEX fails | Stale cache copy, else that lookup is skipped, with a warning. |
| Red Hat throttles the client (HTTP 403 or 429) | The request is retried up to 5 times, waiting for `Retry-After` or with an exponential backoff (1 s, 2 s, 4 s, 8 s). The lookups still refused are reported by **one** warning telling that the results are incomplete. The answers already obtained are cached, so running the scan again completes them. |
| KEV, EPSS or NVD unreachable | Stale cache copy, else nothing, with a warning. |
| Suppressions URL unreachable | Last cached copy, else none, with a warning. |
| Local file given by the user missing or invalid | Error. |

A failed lookup can therefore hide findings: it is logged, and the scan still succeeds.

## 6. Cache

Under `--cache-dir` (default `~/.wildfly-antenna-cache`). `--no-cache` disables it.

| Bucket | Content | Expiry |
|---|---|---|
| `osv` | OSV advisory ids per package and version | `--cache-max-age` (24 hours), stale copy used on failure |
| `osv_vuln` | OSV advisory documents | 7 times `--cache-max-age`, stale copy used on failure |
| `rh_pkg` | Red Hat CVEs per package | `--cache-max-age` (24 hours), stale copy used on failure |
| `csaf_vex` | Red Hat VEX documents | 7 times `--cache-max-age`, stale copy used on failure |
| `kev`, `epss`, `nvd` | Exploit data, NVD answers | 24 hours, stale copy used on failure |
| `suppressions` | Rules fetched from a URL | refetched each scan, last copy as fallback |

Expiry is by file modification time.

## 7. Output

CycloneDX JSON. The spec version of the input is kept, with a minimum of 1.4. The input document is otherwise
unchanged. The scanner is added to `metadata.tools.components`.

Each entry of `vulnerabilities`:

| Field | Content |
|---|---|
| `bom-ref` | `vuln-<id>` |
| `id`, `source` | The primary id, and the source it comes from |
| `references`, `advisories` | Links, and the Red Hat advisories |
| `ratings`, `cwes` | CVSS ratings, and CWE numbers |
| `description`, `detail` | |
| `analysis` | Downstream only, section 4.3 |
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

The console table has the columns `COMPONENT VERSION [SHADED IN] CVE SEVERITY [EPSS KEV] FIXED IN [ANALYSIS]`. `EPSS`
appears when `--epss` found scores, `KEV` when `--kev` found known exploited CVEs, `ANALYSIS` when a downstream
component is present. `SHADED IN` appears when a vulnerable component is nested in another one (shaded or bundled into
it, for example the libraries embedded in a client JAR): it names the enclosing component, `-` for a component of the top
level. A component present at the top level and nested elsewhere is two rows, as fixing one does not fix the other. A
component present several times at the same place is one row. Cells are truncated to `--width`.

## 8. Known limitations

- **A new vulnerability can be missed for up to 24 hours.** The OSV and Red Hat answers are cached for `--cache-max-age`
  (24 hours). Use `--no-cache` to see a vulnerability published after the last scan sooner. The advisory and VEX documents
  are kept 7 times longer: an advisory edited in between is seen after that delay.
- **The NVD fallback is slow without an API key.** At 6.5 s per request, a cold scan of 48 lookups takes about five
  minutes. The answers are cached for 24 hours.
- **The CPE mapping is curated and incomplete.** An artifact absent from it is never queried in NVD. A bundled mapping
  must be maintained as artifacts change.
- **On the WildFly bootable JAR, the fallback adds nothing so far.** 48 components were queried, 47 returned nothing,
  and the one finding was suppressed by a WildFly rule. The result remains 7 CVEs, as with OSV alone.
- **Ecosystems.** Only Maven and npm components are looked up.
- **No suppression for the bundled npm components.**
- **Completeness of OSV** against a CPE-based tool (OWASP Dependency-Check) has not been measured.
- **Maven plugin.** `wildfly-maven-plugin` scans during the build when `securityScan` (property
  `wildfly.security.scan`) is set, disabled by default. `securityScanKev` (`wildfly.security.scan.kev`) and
  `securityScanEpss` (`wildfly.security.scan.epss`) enable the KEV and EPSS enrichment, both disabled by default. The
  other settings are fixed (default cache, WildFly suppressions) and the NVD fallback is not exposed.

## 9. Reference results

| SBOM | Components | Result |
|---|---|---|
| JBoss EAP 8.1.9.1 | 1007 | 274 CVEs on 221 components, identical to the Python scanner |
| WildFly | not recorded | 7 CVEs |
| WildFly bootable JAR | 1187 | 7 CVEs on 6 components, with or without the NVD fallback |
| Manifest `org.wildfly.channels:wildfly:42.0.1.Final` (+ `wildfly-ee`) | 804 streams (136 + 669, one in both) | 3 CVEs on 2 streams |
