# wildfly-antenna

Scans WildFly and JBoss EAP for known vulnerabilities, and prints them as a table, with a summary by severity. It scans
what a server **is** (an actual packaged server) and what a server **could be** (a channel manifest). For a packaged
server it also writes its CycloneDX SBOM, enriched with the vulnerabilities found.

## It knows how WildFly is packaged

`wildfly-antenna` is not a generic SBOM scanner. It understands how WildFly and JBoss EAP are delivered, so it finds
the SBOM where WildFly puts it, it sees the libraries a generic scanner overlooks, and it can scan the versions a
channel manifest manages before any server is built.

**An actual packaged server.** Give it the server as you have it; it locates the SBOM itself. The findings are printed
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

**Upstream and downstream.** WildFly (community) and JBoss EAP (Red Hat built) are told apart per component. Upstream
components are matched through OSV.dev, Red Hat built ones through Red Hat CSAF VEX data, and the WildFly triage
suppressions apply to WildFly only. The product CPE of an EAP or EAP XP SBOM is taken from the SBOM itself. See
[JBoss EAP](docs/jboss-eap.md). A channel manifest has no product CPE: it is scanned as upstream.

**Shaded and nested artifacts.** A WildFly server ships the same library several times: as a module, and shaded or
bundled in other artifacts. For example:

- `jboss-client` (and `jboss-cli-client`) bundle copies of their dependencies, such as `undertow-core`;
- `hal-console` (`org.jboss.hal:hal-console`), the management console, embeds npm packages such as `bootstrap`,
  `moment` and `uuid`.

Every nested component of an actual server is scanned, and each shaded copy is reported with the artifact it is shaded
in, see [Shaded components](#shaded-components) below.

Matching is on exact package and version. CISA KEV and FIRST EPSS can optionally add exploit data (`--kev`, `--epss`),
and an optional NVD fallback covers what OSV does not know. On a terminal the findings are colored by severity.

```bash
mvn -q install
# an actual packaged server
java -jar cli/target/wildfly-antenna.jar bootable-server.jar
# a potential server: the artifacts a channel manifest manages
java -jar cli/target/wildfly-antenna.jar --manifest org.wildfly.channels:wildfly
```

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

A first scan of a distribution makes thousands of requests (OSV.dev, Red Hat, and optionally KEV, EPSS and NVD). The
answers are cached on disk so that the next scans are served locally, in about a second, and so that a service being
down does not stop a scan.

- **Where.** One JSON file per answer, in `~/.wildfly-antenna-cache`, in one directory per kind of answer. Change the
  location with `--cache-dir`, and disable the cache with `--no-cache` (nothing is read or written).
- **Expiry.** An answer is used while it is younger than `--cache-max-age` (24 hours by default), measured from the
  time it was stored. An older answer is requested again. The documents that rarely change, the OSV advisories and the
  Red Hat VEX documents, are kept 7 times longer.
- **Empty answers.** An answer that is empty (a package without known vulnerability) expires like any other, so a
  vulnerability published later is found by a later scan.
- **When a service is unreachable**, the expired copy is used and a warning says so (`using the last copy`), rather than
  reporting no vulnerability. If nothing is cached for it, that lookup is skipped, with a warning.
- **What is cached.**

  | Directory | Content | Kept |
  |---|---|---|
  | `osv` | OSV advisory ids of a package version | `--cache-max-age` (24 hours) |
  | `osv_vuln` | OSV advisory documents | 7 times `--cache-max-age` |
  | `rh_pkg` | Red Hat CVEs of a package | `--cache-max-age` (24 hours) |
  | `csaf_vex` | Red Hat VEX documents | 7 times `--cache-max-age` |
  | `kev`, `epss`, `nvd` | Exploit data and NVD answers, when requested | 24 hours |
  | `suppressions` | WildFly triage rules, refetched at every scan | last copy used as a fallback |

A scan can therefore miss a vulnerability published within the last 24 hours, if the package was scanned in between.
Use `--no-cache`, or a smaller `--cache-max-age`, to see a vulnerability published after your last scan. See
[Cache](docs/cli.md#cache) for the details and the [specification](docs/specification.md#6-cache) for the rules.

- [Command line](docs/cli.md)
- [Specification](docs/specification.md): sources and strategy for WildFly and the community libraries
- [JBoss EAP](docs/jboss-eap.md): Red Hat built components, the product CPE, Red Hat security data
- [Architecture](docs/architecture.md)
