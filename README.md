# wildfly-antenna

**A vulnerability scanner tailored for WildFly.**

`wildfly-antenna` understands how a WildFly server is built and what it contains, and reports the vulnerabilities
that matter for it:

- **Scans a provisioned server**, from the CycloneDX SBOM that WildFly generates during provisioning.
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

**Shaded and nested artifacts.** A WildFly server ships the same library several times: as a module, and shaded or
bundled in other artifacts. For example:

- `jboss-client` (and `jboss-cli-client`) bundle copies of their dependencies, such as `undertow-core`;
- `hal-console` (`org.jboss.hal:hal-console`), the management console, embeds npm packages such as `bootstrap`,
  `moment` and `uuid`.

Every nested component of an actual server is scanned, and each shaded copy is reported with the artifact it is shaded
in, see [Shaded components](#shaded-components) below.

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
  | `suppressions` | WildFly triage rules, refetched at every scan | last copy used as a fallback |

A scan can therefore miss a vulnerability published within the last 24 hours, if the package was scanned in between.
Use `--no-cache`, or a smaller `--cache-max-age`, to see a vulnerability published after your last scan. See
[Cache](docs/cli.md#cache) for the details and the [specification](docs/specification.md#4-cache) for the rules.

- [Command line](docs/cli.md)
- [Specification](docs/specification.md): sources and strategy
- [Architecture](docs/architecture.md)
