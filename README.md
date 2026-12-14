# wildfly-antenna

**A vulnerability scanner tailored for WildFly, and for the JVM it runs on.**

`wildfly-antenna` understands how a WildFly server is built and what it contains, and reports the vulnerabilities
that matter for it:

- **Scans a provisioned server**, from the CycloneDX SBOM that WildFly generates during provisioning.
- **Scans the JVM the server runs on** (Eclipse Temurin and the Red Hat build of OpenJDK), by default the JVM that runs
  the scanner, or the one given with `--jvm`. See [JVM vulnerabilities](docs/jvm.md).
- **Applies the triage decisions** of the WildFly team.
- **Scans before the server exists**, from a WildFly channel manifest.
- **Reports what is needed to act**: severity, fixing version and, optionally, exploit data.
- **Enriches the SBOM** of the server with the vulnerabilities found.

> **Note:** `wildfly-antenna` is going to be integrated in the WildFly Maven Plugin, so that a server can be scanned
> when it is provisioned. This repository provides the scanner, and a command line to use it today.

## Getting started

Requires Java 17 or later and Maven.

1. **Build.**

   ```bash
   mvn install
   ```

   This creates the executable `cli/target/wildfly-antenna.jar`.

2. **Scan a WildFly installation.** Give it the directory of the server. It reads the `sbom.cdx.json` at the root of
   the installation, so the server must have been provisioned with its SBOM.

   ```bash
   java -jar cli/target/wildfly-antenna.jar /opt/wildfly
   ```

   The findings are printed as a table, with a summary by severity. The enriched SBOM is written in the current
   directory, as `sbom.enriched.cdx.json`. Nothing is written inside the installation.

   The JVM running the scanner is scanned too. If the server runs on another JVM, say which one with
   `--jvm temurin:21.0.7` (or skip it with `--no-jvm`).

To scan the artifacts a channel manifest manages instead, see [A potential server](#it-knows-how-wildfly-is-packaged)
below, or the [command line](docs/cli.md).

## It knows how WildFly is packaged

`wildfly-antenna` understands how WildFly is delivered, so it finds
the SBOM where WildFly puts it, it knows the shaded JARs that WildFly provisions, it applies the triage decisions of
the WildFly team, and it can scan the versions a channel manifest manages before any server is built.

**An actual provisioned server.** Give it the server as you have it; it locates the SBOM itself. The findings are printed
as a table, and the CycloneDX SBOM of the server is also written, enriched with them.

| Input | What it does |
|---|---|
| SBOM file (`sbom.cdx.json`) | Reads it. |
| Compressed SBOM (`sbom.cdx.json.gz`) | Detected by its content, not only its name. |
| Installation directory | Reads the `sbom.cdx.json` (or `.gz`) at the root of the server. |
| Bootable JAR | Reads the SBOM embedded in `META-INF/sbom/`. |

This is the content of a real server: its modules, the artifacts shaded in other artifacts, the npm packages of the
console. It is the scan to run on what you ship.

**A potential server: a channel manifest.** A WildFly channel manifest is not an SBOM. It is the list of the Maven
artifacts, with their versions, that WildFly manages: the content a server can have. Give it the Maven coordinates of
the manifest (`--manifest`), `org.wildfly.channels:wildfly:42.0.1.Final`, or just `org.wildfly.channels:wildfly` for the
latest final version. The manifest is resolved from Maven, the manifests it `requires` (`wildfly-ee`) are followed, and
every stream with a fixed version is scanned. The findings are printed as the same table, and no SBOM is written, as
there is no server.

A manifest tells which versions are vulnerable, so you can act before building a server. It cannot tell what a given
server contains: whether an artifact is provisioned, or shaded in another one, is known only of an actual server.

**Where the findings come from.** Components are matched through OSV.dev, on the exact package and version. A channel
manifest is scanned the same way.

**WildFly triage suppressions.** A generic scanner reports every vulnerability a database lists for a library, including
the ones that do not apply to how WildFly uses it, and has no way to know the decisions of the WildFly team. The team
triages the findings and records the CVEs that do not apply in a shared `suppressions.yaml`. `wildfly-antenna` fetches
these rules and applies them natively: a suppressed finding is removed from the table and from the SBOM, and a rule
stops applying when its `until` date has passed. Use `--suppressions FILE|URL` for your own rules, or `--no-suppressions`
to see everything. See the [specification](docs/specification.md#24-suppression-policy).

**NVD mapping, updated for each WildFly release.** NVD identifies a library by CPE, not by Maven coordinates. The
optional NVD fallback (`--nvd-fallback`) therefore relies on a curated mapping from `groupId:artifactId` to NVD CPE
(`vendor:product`), bundled with the scanner, in which every artifact is listed with its actual `groupId:artifactId`.
This mapping is updated for each new WildFly release, from the artifacts of that release, so that the libraries it adds
are looked up in NVD. An artifact absent from the mapping is not asked to NVD. See
[The CPE mapping](docs/specification.md#23-the-cpe-mapping).

**Shaded and nested artifacts.** A WildFly server ships the same library several times: as a module, and shaded or
bundled in other artifacts. For example:

- `jboss-client` (and `jboss-cli-client`) bundle copies of their dependencies, such as `undertow-core`;
- `hal-console` (`org.jboss.hal:hal-console`), the management console, embeds npm packages such as `bootstrap`,
  `moment` and `uuid`.

Every nested component of an actual server is scanned, and each shaded copy is reported with the artifact it is shaded
in, see [Shaded components](#shaded-components) below.

**The JVM.** The JVM a server runs on is not in its SBOM. The scan also reports the OpenJDK vulnerabilities of the JVM
running the scanner, or of the one given with `--jvm` (`--no-jvm` to skip it). Two vendors are supported: Eclipse Temurin
(`--jvm temurin:21.0.7`), scanned with the Temurin Vulnerability Disclosure Report, and the Red Hat build of OpenJDK
(`--jvm redhat:21.0.13.1.2`). See [JVM vulnerabilities](docs/jvm.md).

**The Red Hat build of OpenJDK** (21 and later) is scanned with the Red Hat VEX documents of its package instead, as Red
Hat backports fixes. `java -version` does not show the version of the package, so it is given in full with
`--jvm redhat:21.0.13.1.2` (`rpm -q java-21-openjdk`), and compared with the builds that fix each CVE. See
[the Red Hat case](docs/jvm.md#5-red-hat-build-of-openjdk-case).

The result for Temurin is **the one of the OpenJDK source**. A fix Adoptium ships in its own build before the OpenJDK
update is not known, so such a CVE is reported although the build is fixed. See
[the limits](docs/jvm.md#45-limits-specific-to-the-vendor).

**The version must exist.** A Temurin release that does not exist is not scanned, and from release 17 a version that is not a release of Temurin (Adoptium list), or not a build
of the Red Hat package that fixes a CVE, is **not scanned** (a warning), never reported clean. See
[the check](docs/jvm.md#47-the-version-must-exist).

**The other vendors are not supported** (Oracle JDK, Zulu, Corretto, Microsoft, Liberica, SapMachine, IBM Semeru
Runtimes, Eclipse OpenJ9, GraalVM): a running JVM of those is not scanned (a warning), and `--jvm zulu:...` is an error.
See [why](docs/jvm.md#46-not-supported-ibm-semeru-runtimes-eclipse-openj9-and-graalvm).

Matching is on exact package and version. CISA KEV and FIRST EPSS can optionally add exploit data (`--kev`, `--epss`),
and an optional NVD fallback covers what OSV does not know. On a terminal the findings are colored by severity.

## Shaded components

A distribution rarely contains a library only once. Client jars (`jboss-client`, `jboss-cli-client`) bundle shaded
copies of their dependencies, and the web console embeds npm packages. A scanner that looks at the top level only, or
that merges identical coordinates, reports a library as fixed while a vulnerable copy remains inside another component.

`wildfly-antenna` scans every nested component and **lists each shaded copy as its own row**, with the component it is
shaded in (illustrative output):

```
COMPONENT                      VERSION      SHADED IN                 CVE             SEVERITY  FIXED IN
io.undertow:undertow-core      2.4.4.Final  -                         CVE-2026-XXXXX  high      2.4.5.Final
io.undertow:undertow-core      2.4.4.Final  jboss-client              CVE-2026-XXXXX  high      2.4.5.Final
bootstrap                      3.4.1        org.jboss.hal:hal-console CVE-2026-XXXXX  medium    3.4.2
```

Upgrading the top level library does not fix the shaded copy: both rows must be addressed, by rebuilding the component
that embeds it. The `SHADED IN` column appears only when a vulnerable component is nested. See the
[findings table](docs/cli.md#findings-table) and the [specification](docs/specification.md#shaded-components).

## Data caching

A first scan of a distribution makes thousands of requests (OSV.dev, and optionally KEV, EPSS and NVD). The
answers are cached on disk so that the next scans are served locally, in about a second, and so that a service being
down does not stop a scan.

- **Where.** One JSON file per answer, in `~/.wildfly-antenna-cache`, in one directory per kind of answer. Change the
  location with `--cache-dir`, and disable the cache with `--no-cache` (nothing is read or written).
- **Expiry.** An answer is used while it is younger than `--cache-max-age` (24 hours by default), measured from the
  time it was stored. An older answer is requested again. The documents that rarely change, the OSV advisories, are
  kept 7 times longer.
- **Empty answers.** An answer that is empty (a package without known vulnerability) expires like any other, so a
  vulnerability published later is found by a later scan.
- **When a service is unreachable**, the expired copy is used and a warning says so (`using the last copy`), rather than
  reporting no vulnerability. If nothing is cached for it, that lookup is skipped, with a warning.
- **What is cached.**

  | Directory | Content | Kept |
  |---|---|---|
  | `osv` | OSV advisory ids of a package version | `--cache-max-age` (24 hours) |
  | `osv_vuln` | OSV advisory documents | 7 times `--cache-max-age` |
  | `kev`, `epss`, `nvd` | Exploit data and NVD answers, when requested | 24 hours |
  | `openjdk_vdr` | The Temurin VDR (JVM scan) | a release is kept, the latest one is looked up every 24 hours |
  | `openjdk_releases` | The Adoptium list of the Temurin versions of a release, to check the version of a Temurin JVM | `--cache-max-age`, stale copy used on failure |
  | `openjdk_vex` | The Red Hat VEX documents of OpenJDK, reduced to the streams 21 and later (JVM scan) | 7 times `--cache-max-age` |
  | `suppressions` | WildFly triage rules, refetched at every scan | last copy used as a fallback |

A scan can therefore miss a vulnerability published within the last 24 hours, if the package was scanned in between.
Use `--no-cache`, or a smaller `--cache-max-age`, to see a vulnerability published after your last scan. See
[Cache](docs/cli.md#cache) for the details and the [specification](docs/specification.md#4-cache) for the rules.

- [Command line](docs/cli.md)
- [Specification](docs/specification.md): sources and strategy
- [JVM vulnerabilities](docs/jvm.md)
- [Architecture](docs/architecture.md)

## CPE mapping tool

`tools/cpe-mapping` builds `wildfly-antenna-cpe-mapping.jar`, a shaded jar that checks the CPE mapping against an
SBOM and the NVD CPE dictionary:

```
java -jar tools/cpe-mapping/target/wildfly-antenna-cpe-mapping.jar SBOM.cdx.json \
    --mapping core/src/main/resources/cpe-mappings.yaml [--update] [--all] [--no-search]
```

The mapping file has three sections, each sorted by `groupId`, then `artifactId`, and an artifact is in one only:
`mappings` (what the scanner uses), `notMapped` (artifacts looked at and not mapped, with the reason) and `toCheck`
(artifacts nobody has decided about yet, with candidate products). The scanner ignores the last two.

- It looks up, for each `vendor:product` of the artifacts found in the SBOM (every one with `--all`), whether NVD still
  has a CPE for it. Export `NVD_API_KEY` to ask every 0.7 s instead of every 6.5 s (it must be exported: `source` of a
  file without `export` is not enough).
- A product NVD has deprecated in favour of another one is reported, and replaced in the file with `--update`. The
  comments and the order of the file are kept, a target software (`grpc:grpc:java`) is kept.
- A product that is no longer in the dictionary, or deprecated without a replacement, is reported and never changed:
  it needs a decision.
- A product asked about several versions is reported, so that an artifact versioned on its own is noticed
  (`resteasy-tracing-api`).
- An artifact of the SBOM that is in none of the three sections is **new**. For each one, the tool searches the NVD CPE
  dictionary for products whose name looks alike (`--no-search` only lists them). With `--update`, it adds the artifact
  to `toCheck`, in its sorted place, with the candidates, and never to `mappings`: a name that looks alike is not proof
  (`jakarta.json.bind-api` finds `isc:bind`, the DNS server). Most candidates are unrelated.
- At the end, the tool prints the artifacts to check: for each one, confirm the product and that the artifact is
  versioned like the product, then move it to `mappings` or to `notMapped` with the reason.
- An NVD answer `429` for a search leaves the artifact out of `toCheck`, it is reported as not searched: run again.
- The exit status is 0 if the mapping is up to date for the SBOM, 1 if something has to be replaced or looked at, 2 if
  the tool could not run.

## TODO tasks

- **For each WildFly release, update the CPE mapping** (`core/src/main/resources/cpe-mappings.yaml`) with the latest
  released WildFly SBOM: run the [CPE mapping tool](#cpe-mapping-tool) with `--update`, then check each artifact it
  lists, and move it to `mappings` only if it has a CPE in the NVD dictionary and its version is the one of the project
  of the CPE, else to `notMapped`. Every artifact is listed with its actual `groupId:artifactId`, a wildcard is
  rejected. See [The CPE mapping](docs/specification.md#23-the-cpe-mapping).
- **Cover all the feature-packs of a release, not only two manifests.** The streams to map are those of all the
  feature-packs listed for the release in
  [wildfly-galleon-feature-packs](https://github.com/wildfly/wildfly-galleon-feature-packs/tree/release/42.0.1.Final),
  while the current mapping was built from the streams of `org.wildfly.channels:wildfly` and
  `org.wildfly.channels:wildfly-ee` only.
- **Provide a tool listing the `groupId:artifactId` of a release.** Getting the list of all the artifacts to map by hand
  does not scale. A dedicated tool should resolve the feature-packs and manifests of a WildFly release, list every
  `groupId:artifactId` with its version, and report those that no mapping entry covers.
  The [CPE mapping tool](#cpe-mapping-tool) does it for the artifacts of one SBOM, not for the feature-packs of a
  release.
- **Look up every unmapped artifact in the NVD dictionary, not only the ones that look likely.** The keyword search of
  the CPE dictionary (`keywordSearch`) needs words separated by spaces: `commons io` finds `apache:commons_io`, while
  `commons-io` finds nothing. For the 494 streams of the two 42.0.1.Final manifests that had no entry, a keyword
  search per artifact and a check of the candidates found only `yawkat:lz4_java` (`at.yawk.lz4:lz4-java`) and the
  `google:protobuf-java` of `protobuf-java-util`, now mapped. A keyword search that finds nothing does not prove NVD has
  no product, repeat it with a direct `cpeMatchString` query on the vendor and product when in doubt.
- **Check the target software of the CPEs that several languages share.** A CPE such as `grpc:grpc` is used by the C
  core, Go, Node.js and Java alike. Without a target software, a gRPC-Go CVE is reported against a Java artifact: with
  `io.grpc:grpc-api` 1.70.0, CVE-2026-33186 (gRPC-Go) is found. A mapping value can end with it
  (`"io.grpc:grpc-api": "grpc:grpc:java"`) and NVD then ignores the entries that name another language. Only
  `grpc:grpc` is handled: on the current CVEs of the mapped products, the others name no language (`*` only). This can
  change when NVD records a new CVE, or when a new artifact is mapped to a product that several languages share
  (`google:protobuf`, which holds the C++, Python and Ruby CVEs, is not `protobuf-java`). Each release, check the
  products that are added, and re-check the existing ones. The `*` and `-` entries of `grpc:grpc` remain, they can be
  C core CVEs, and no NVD CVE names `target_sw=java` for it, so a real grpc-java CVE can only be found through them.
- **Find a source for the artifacts NVD has no CPE for, such as Narayana.** The NVD fallback matches on a CPE, and the
  NVD CPE dictionary has no product for Narayana (`org.jboss.narayana.*`, 24 artifacts in the bootable server SBOM,
  also `org.jboss.narayana.rts` in the manifests): no `narayana`, `arjuna` or `jbossxts` product, and eight
  vendor and product guesses (`redhat:narayana`, `jboss:jbossts` and others) return no CPE. NVD has one CVE that
  mentions Narayana, CVE-2024-8447 (a denial of service in the LRA Coordinator), but it is `Deferred` with no
  configuration, so no CPE names a version and a scan that matches on a CPE cannot find it. OSV has nothing for the
  Narayana artifacts tried. This is the state of the data today, not a permanent fact: re-check when NVD enriches the
  CVE or adds a product. Until then these artifacts are reported as clean, which means unknown, not safe. Another source
  is needed, for instance the Red Hat advisories (CSAF VEX), which the scanner only uses for Red Hat builds.
- **Store the suppression list in the scanner.** The WildFly suppression rules are fetched from
  `wildfly-security/wildfly-sca-scanner` at every scan. At some point the list will be maintained per WildFly version:
  the rules can then be bundled with the scanner, one set per version, instead of being fetched.
