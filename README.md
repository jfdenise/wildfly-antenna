# wildfly-antenna

**A vulnerability scanner tailored for WildFly, and for the JVM it runs on.**

`wildfly-antenna` understands how a WildFly server is built and what it contains, and reports the vulnerabilities
that matter for it:

- **Scans a provisioned server**, from the CycloneDX SBOM that WildFly generates during provisioning.
- **Separates server and application findings**: each vulnerable library is reported as shipped by the server (fixed
  by updating the server) or by an application (fixed by upgrading the library and rebuilding the application). It
  scans the applications deployed in an installation (`standalone/deployments` and the content repository) and the
  one packaged in a bootable JAR, and lists the deployments it scanned. See
  [Server and application](#server-and-application).
- **Scans the JVM the server runs on** (any build of OpenJDK, and the Red Hat build of OpenJDK), by default the JVM that runs
  the scanner, or the one given with `--jvm`. See [JVM vulnerabilities](docs/jvm.md).
- **Supports the specifics of the Jakarta EE specifications**: it detects the Jakarta EE platform of a server and
  applies some rules to the findings: a vulnerability that does not apply to the platform or to the JVM (for example
  one that needs the Security Manager, which Jakarta EE 11 and Java 24 and later do not support) is kept, flagged
  `not_affected` with the rule as reason.
  See [Jakarta EE platform detection](docs/jakartaee-platform.md).
- **Applies the triage decisions** of the WildFly team.
- **Scans before the server exists**, from a WildFly channel manifest.
- **Diffs vulnerabilities between releases**, comparing channel manifests, SBOMs, installations or bootable JARs, in any combination, with the `diff` subcommand (`--baseline` and `--target`). See [Manifest and Vulnerability Diffing](docs/manifest-diff.md).
- **Reports what is needed to act**: severity, fixing version and, optionally, exploit data.
- **Produces an SBOM** of the server that lists the vulnerabilities found. The SBOM of the server is not modified.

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

   The findings are printed as a table, with a summary by severity. Nothing is written. With `--enriched-sbom`, the
   enriched SBOM is written in the current directory, as `sbom.enriched.cdx.json` (never inside the installation).

   The JVM running the scanner is scanned too. If the server runs on another JVM, say which one with
   `--jvm temurin:21.0.7` (or skip it with `--no-jvm`).

To scan the artifacts a channel manifest manages instead, see [A potential server](#it-knows-how-wildfly-is-packaged)
below, or the [command line](docs/cli.md).

## It knows how WildFly is packaged

`wildfly-antenna` understands how WildFly is delivered, so it finds
the SBOM where WildFly puts it, it knows the shaded JARs that WildFly provisions, it applies the triage decisions of
the WildFly team, and it can scan the versions a channel manifest manages before any server is built.

**An actual provisioned server.** Give it the server as you have it; it locates the SBOM itself. The findings are printed
as a table, and with `--enriched-sbom` the CycloneDX SBOM of the server is also written, enriched with them.

| Input | What it does |
|---|---|
| SBOM file (`sbom.cdx.json`) | Reads it. |
| Compressed SBOM (`sbom.cdx.json.gz`) | Detected by its content, not only its name. |
| Installation directory | Reads the `sbom.cdx.json` (or `.gz`) at the root of the server, and scans its [deployments](#deployments-of-an-installation). |
| Bootable JAR | Reads the SBOM embedded in `META-INF/sbom/`. |

This is the content of a real server: its modules, the artifacts shaded in other artifacts, the npm packages of the
console. It is the scan to run on what you ship.

### Deployments of an installation

When the input is an installation, the applications deployed in it are scanned too, in `standalone/deployments` (WAR,
EAR, JAR, RAR, SAR, packed or exploded) and in the content repository `standalone/data/content`, where the management
operations store them. The names of the latter come from the `standalone*.xml` files of `standalone/configuration`.

No complete SBOM is produced, and no Maven repository is needed: only what looking for vulnerabilities requires. The
libraries of a deployment, the ones nested in `WEB-INF/lib` or in the modules of an EAR included, are identified by the
`META-INF/maven/<groupId>/<artifactId>/pom.properties` that Maven puts in the jars it builds, and the libraries a jar
shades are listed under it. Archives are read in a stream, nothing is extracted.

The libraries are owned by the deployment, so the findings tell that they are fixed by upgrading them in the application
rather than by updating the server, and the enriched SBOM contains them, nested in an `application` component. A jar
without such a descriptor cannot be identified: it is reported by a warning and its vulnerabilities are not looked up.
Only standalone installations are scanned, not domain mode, and not a manifest or a bootable JAR.

**A potential server: a channel manifest.** A WildFly channel manifest is not an SBOM. It is the list of the Maven
artifacts, with their versions, that WildFly manages: the content a server can have. Give it the Maven coordinates of
the manifest (`--manifest`), `org.wildfly.channels:wildfly:42.0.1.Final`, or just `org.wildfly.channels:wildfly` for the
latest final version. The manifest is resolved from Maven, the manifests it `requires` (`wildfly-ee`) are followed, and
every stream with a fixed version is scanned. The findings are printed as the same table, and no SBOM is written, as
there is no server.

A manifest tells which versions are vulnerable, so you can act before building a server. It cannot tell what a given
server contains: whether an artifact is provisioned, or shaded in another one, is known only of an actual server.

**Diffing releases and manifests.** Compare the vulnerabilities of two channel manifests using the `diff` command:
`wildfly-antenna diff --baseline org.wildfly.channels:wildfly:39.0.0.Final --target org.wildfly.channels:wildfly:42.0.1.Final`.
Each side can also be an SBOM, an installation or a bootable JAR, e.g. `--baseline org.wildfly.channels:wildfly:42.0.1.Final --target /opt/wildfly`.
The diff evaluates both sides against live advisory feeds to report what was **fixed**, **introduced**, and
**unresolved** between releases. See [Manifest and Vulnerability Diffing](docs/manifest-diff.md).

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

**The JVM.** The JVM a server runs on is not included in its SBOM, so `wildfly-antenna` scans it alongside server components. By default, it scans the JVM running the scanner; use `--jvm VENDOR:VERSION` to specify the target runtime, or `--no-jvm` to skip.

- **Community OpenJDK builds** (`temurin:21.0.7` or `openjdk:21.0.7` for Zulu, Corretto, Oracle, etc.) are matched against the Eclipse Adoptium Temurin Vulnerability Disclosure Report (VDR).
- **Red Hat build of OpenJDK** (`redhat:21.0.13.1.2`, Java 21+) is matched against Red Hat CSAF VEX advisories using the package version (`rpm -q java-21-openjdk`).
- **Unsupported runtimes:** IBM Semeru Runtimes, Eclipse OpenJ9, and GraalVM are not supported because their vulnerabilities diverge from standard OpenJDK advisories.

For details on version validation, data sources, and out-of-cycle fixes, see [JVM vulnerabilities](docs/jvm.md).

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

## Server and application

A vulnerable server component is fixed by updating the server, a vulnerable library of an application by upgrading it
and rebuilding. Who ships what depends on the input:

| Input | Owners |
|---|---|
| Bootable JAR | The SBOM tells: the components the server framework `provides` belong to the server, the deployments (`application` components) and the other components packaged with the server belong to the application. |
| Installation with deployments | The libraries of each deployment found in `standalone/deployments` and in the content repository belong to that deployment, see [Deployments of an installation](#deployments-of-an-installation). The SBOM of the server does not say who ships its own components, they have no owner (`-`). |
| Installation without deployments, SBOM of a server alone, manifest | No application, no `OWNER` column. |

Whatever the input, the deployments are listed on the `Deployments:` line of the summary.

When there is an application, `wildfly-antenna` adds an `OWNER` column, lists the application first, and ends with a
line by owner saying how its findings are fixed (illustrative output):

```
COMPONENT                        VERSION  SHADED IN                           OWNER        CVE             SEVERITY  FIXED IN
org.apache.commons:commons-text  1.9      org.wildfly.quickstarts:kitchensink application  CVE-2022-42889  critical  1.10.0
io.undertow:undertow-core        2.4.3    -                                   server       CVE-2026-XXXXX  medium    -

Application (org.wildfly.quickstarts:kitchensink): 1 package, 1 vulnerability, 1 with a fixed version; fixed by upgrading these dependencies in the application.
Server (WildFly 41.0.1.Final): 1 package, 1 vulnerability, 0 with a fixed version; fixed by updating the server.
```

The WildFly triage suppressions only describe the server: they are never applied to the libraries of an application. The
enriched SBOM records the owner of each vulnerable component and a recommendation by vulnerability. See the
[specification](docs/specification.md#25-ownership-server-and-application).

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
- [Manifest and vulnerability diffing](docs/manifest-diff.md)
- [Jakarta EE platform detection](docs/jakartaee-platform.md)
- [Application reachability](docs/application-reachability.md) (proposal, not implemented)
- [CPE mapping tool](docs/cpe-mapping-tool.md)
- [Architecture](docs/architecture.md)

## TODO tasks

- **For each WildFly release, update the CPE mapping** (`core/src/main/resources/cpe-mappings.yaml`) with the latest
  released WildFly SBOM: run the [CPE mapping tool](docs/cpe-mapping-tool.md) with `--update`, then check each artifact it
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
  The [CPE mapping tool](docs/cpe-mapping-tool.md) does it for the artifacts of one SBOM, not for the feature-packs of a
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
