# Command line

How to run `wildfly-antenna`. What it reports, and from which source, is in [specification.md](specification.md).

## Build

Requires Java 17 or later and Maven.

```bash
mvn install
```

This builds one executable jar:

```
cli/target/wildfly-antenna.jar
```

The examples below use `wildfly-antenna` for `java -jar cli/target/wildfly-antenna.jar`:

```bash
alias wildfly-antenna='java -jar cli/target/wildfly-antenna.jar'
```

## Usage

```
wildfly-antenna [OPTIONS] <SBOM | DIR | JAR>
wildfly-antenna [OPTIONS] --manifest <GA[V]>[,<GA[V]>...]
wildfly-antenna diff --baseline <GA[V]|SBOM|DIR|JAR> --target <GA[V]|SBOM|DIR|JAR> [OPTIONS]
```

The input is one of:

| Input | Example | What is read |
|---|---|---|
| SBOM | `sbom.cdx.json` | The CycloneDX JSON file. |
| Compressed SBOM | `sbom.cdx.json.gz` | Same, gzip is detected from the content or the `.gz` name. |
| Installation directory | `/opt/wildfly` | `sbom.cdx.json`, else `sbom.cdx.json.gz`, at the root, and the deployments of `standalone/deployments` and of the content repository, whose libraries are scanned as an application. |
| Bootable JAR | `server-bootable.jar` | `META-INF/sbom/sbom.cdx.json`, else `.gz`. |

The scan prints a findings table, see [Findings table](#findings-table). It writes the enriched SBOM only with
`--enriched-sbom` or `--output`.

With `--manifest`, the input is instead one or more WildFly channel manifests, given by their Maven coordinates
`groupId:artifactId:version`, or `groupId:artifactId` for the latest final version (no Alpha, Beta, CR or SNAPSHOT). They are resolved from Maven Central (the local Maven repository is used as a cache), the manifests they require are scanned too, and every stream with a fixed version is scanned
as a Maven component. No SBOM is written, only the findings table is printed. `--enriched-sbom` and `--output` cannot be
used with it.

## Options

| Option | Default | Description |
|---|---|---|
| `--manifest GA[V]` | | Scan the streams of a channel manifest, for example `org.wildfly.channels:wildfly:42.0.1.Final`. Without version, the latest final one. Repeatable or comma separated. Replaces the SBOM argument. |
| `--management-url[=URL]` | off, `http://localhost:9990` without value | Ask the **running server** which modules each of its deployments depends on, and print them. See [Deployment modules](#deployment-modules). Write the value as `--management-url=URL`, or give the SBOM first, as the value is optional. Not with `--manifest`, not for `diff`. |
| `--enriched-sbom` | off | Write the SBOM enriched with the vulnerabilities found, to the default file of [Output](#output). Not with `--manifest`. |
| `-o`, `--output FILE` | see [Output](#output) | The file to write the enriched SBOM to. Implies `--enriched-sbom`. Not with `--manifest`. |
| `--suppressions FILE\|URL` | the WildFly rules on GitHub | Suppression rules. |
| `--no-suppressions` | | Do not apply suppression rules. |
| `--kev` | off | Add whether each CVE is in the CISA Known Exploited Vulnerabilities catalog. |
| `--epss` | off | Add the FIRST EPSS probability of exploitation of each CVE. |
| `--jvm VENDOR:VERSION` | the JVM running the scanner | The JVM the server runs on, whose OpenJDK vulnerabilities are reported, for example `temurin:21.0.7`. For the Red Hat build of OpenJDK (21 and later) the version is the one of its package, `redhat:21.0.13.1.2` (`rpm -q java-21-openjdk`). See [JVM vulnerabilities](jvm.md). An invalid value is an error. |
| `--no-jvm` | | Do not scan a JVM. Not with `--jvm`. |
| `--nvd-fallback` | off | Query NVD for components OSV found nothing for. |
| `--cpe-mappings FILE\|URL` | bundled mapping | Maven artifact to CPE mapping used by `--nvd-fallback`. |
| `--cache-dir DIR` | `~/.wildfly-antenna-cache` | Directory of the response cache. |
| `--no-cache` | | Do not read or write the cache. |
| `--cache-max-age HOURS` | `24` | How long a cached OSV answer is used before it is asked again. The advisory documents are kept 7 times longer. |
| `--workers N` | `20` | Number of parallel lookups. A service may answer HTTP 403 or 429 when it gets too many requests: the scanner retries, and warns if some lookups stay refused. Use fewer workers then. |
| `--timeout SECONDS` | `30` | Timeout of each HTTP request. |
| `--width N` | `120` | Width of the findings table. Longer cells are truncated. |
| `-v`, `--verbose` | | Print the progress of the scan. |
| `-h`, `--help` | | Show the help. |
| `-V`, `--version` | | Show the version. |

Environment variable:

| Variable | Description |
|---|---|
| `NVD_API_KEY` | NVD API key. Used by `--nvd-fallback` only. Reduces the delay between NVD requests from 6.5 s to 0.7 s. It cannot be passed as an option. |
| `WILDFLY_ANTENNA_USER`, `WILDFLY_ANTENNA_PASSWORD` | The management user and its password. Used by `--management-url` only, and only when the server does not accept the local user (another host). Neither can be passed as an option, and the URL cannot contain them. |

## Examples

Scan a WildFly channel manifest (and the `wildfly-ee` manifest it requires), nothing is written:

```bash
wildfly-antenna --manifest org.wildfly.channels:wildfly:42.0.1.Final
```

Scan the latest final version of the manifest, and of the manifests it requires if they are given without version:

```bash
wildfly-antenna --manifest org.wildfly.channels:wildfly
```

Diff vulnerabilities between two versions of a channel manifest, reporting what is fixed, introduced, and unresolved:

```bash
wildfly-antenna diff --baseline org.wildfly.channels:wildfly:39.0.0.Final --target org.wildfly.channels:wildfly:42.0.1.Final
```

Each side of the diff is either channel manifests, or one SBOM, installation or bootable JAR, and the two sides are independent.
Diff an installation against a release, or two SBOMs:

```bash
wildfly-antenna diff --baseline org.wildfly.channels:wildfly:42.0.1.Final --target /opt/wildfly
wildfly-antenna diff --baseline old/sbom.cdx.json --target new/sbom.cdx.json
```

A value naming an existing file or directory is an SBOM, an installation or a bootable JAR, else it is the coordinates of a
manifest. When a manifest is compared with an SBOM, an installation or a bootable JAR, its streams are trimmed to the
artifacts the SBOM contains, shaded ones included. The version of the manifest side for a component shaded in the SBOM is
the one of the stream of its artifact, or `not in manifest` if there is none. A dependency of an application of a bootable
JAR is not managed by a manifest: it is never `fixed` or `introduced` by it, it is `unresolved` with `not managed`, and the
table has an `OWNER` column (`server`, `application`). No SBOM is written. The JVM is scanned only with `--jvm`.

Scan a WildFly SBOM. The WildFly suppression rules are fetched and applied:

```bash
wildfly-antenna sbom.cdx.json
```

Scan an installation, and a bootable JAR:

```bash
wildfly-antenna /opt/wildfly
wildfly-antenna server-bootable.jar
```

Choose the output file:

```bash
wildfly-antenna sbom.cdx.json -o result/sbom.scanned.cdx.json
```

Add the NVD fallback, with a key:

```bash
export NVD_API_KEY=<your key>
wildfly-antenna server-bootable.jar --nvd-fallback
```

Without a key the fallback still works, but see [Timings](#timings).

Use your own suppression rules, from a file or a URL, or none:

```bash
wildfly-antenna sbom.cdx.json --suppressions ./my-suppressions.yaml
wildfly-antenna sbom.cdx.json --suppressions https://example.org/suppressions.yaml
wildfly-antenna sbom.cdx.json --no-suppressions
```

Use your own CPE mapping for the NVD fallback:

```bash
wildfly-antenna sbom.cdx.json --nvd-fallback --cpe-mappings ./cpe-mappings.yaml
```

The file has this format. Every key is an actual `groupId:artifactId`: a wildcard (`*`) is rejected, so that an
artifact added later to a project, with a version of its own, is never mapped by accident:

```yaml
mappings:
  "org.apache.kafka:kafka-clients": "apache:kafka"
  "org.jboss.resteasy:resteasy-core": "redhat:resteasy"
```

Add the CISA KEV and FIRST EPSS exploit data, each one can be used alone:

```bash
wildfly-antenna sbom.cdx.json --kev --epss
```

Scan for the JVM the server runs on, not the one running the scanner (the JVM scan is on by default, and is not done
with `--manifest`):

```bash
wildfly-antenna sbom.cdx.json --jvm temurin:21.0.7
wildfly-antenna sbom.cdx.json --no-jvm
```

Scan without the cache:

```bash
wildfly-antenna sbom.cdx.json --no-cache
```

## Output

### Enriched SBOM

The enriched SBOM is not written unless `--enriched-sbom` or `--output` is given. With `--enriched-sbom`, the default
file is written next to the input, named after it:

| Input | Default output |
|---|---|
| `sbom.cdx.json` | `sbom.enriched.cdx.json` |
| `sbom.cdx.json.gz` | `sbom.enriched.cdx.json` |
| `server-bootable.jar` | `server-bootable.enriched.cdx.json` |
| `/opt/wildfly` | `sbom.enriched.cdx.json`, in the current directory. Nothing is written inside the installation. |

The file is CycloneDX JSON. Its content is described in the [specification](specification.md#5-output).

### Jakarta EE platform

Besides the table, the scan prints on the error output the Jakarta EE platform it scanned, for an SBOM, an
installation, a bootable JAR, `--manifest` and, for both sides, `diff`. For an SBOM, an installation and a bootable JAR
it also prints the JVM of the scan, and for `--manifest` and `diff` only when `--jvm` is given:

```
Jakarta EE platform: Jakarta EE 11 (9 of 9 specification APIs found)
JVM: temurin:25.0.1 (--jvm)
```

The platform is detected from the versions of the Jakarta specification APIs, and is `unknown` or `ambiguous` when they
do not tell. The JVM is the one of `--jvm` or, by default, the one running the scanner, which may not be the one the
server runs on. A vulnerability that does not apply to the platform or to the JVM of the scan (for example one that needs the
Security Manager, on Jakarta EE 11 or on Java 24 and later) is kept in the table with `not_affected` in the `ANALYSIS`
column, and a last line names the rule and the CVEs. A vulnerability that already has an analysis keeps its state, the
rule is appended to its detail, and the column says `<state>,not_applicable(<rule>)`, for example `in_triage,not_applicable(security-manager)`.
See [Jakarta EE platform detection](jakartaee-platform.md).

### Deployment modules

With `--management-url`, the scan asks a **running** server which modules each deployment depends on (the
`list-modules` operation of a deployment), and prints one line by deployment after the JVM:

```
Deployment Modules:
  helloworld.war   86 modules  (system 86, local 0, user 0)
  kitchensink.war  100 modules  (system 99, local 0, user 1)
  batch.jar        not collected: not enabled
```

A deployment that is not enabled has no answer and is listed as **not collected**, which is not "no dependency". The
modules are not yet related to the components of the SBOM, the findings table does not change (see
[application reachability](application-reachability.md)). With `-v` the modules follow, grouped as the server groups
them, with their `export` and `optional` flags.

The management interface is asked as the WildFly CLI does. On the **same host** no credentials are needed, the server
accepts the local user. For a server on another host use `https` and set `WILDFLY_ANTENNA_USER` and
`WILDFLY_ANTENNA_PASSWORD`. `http` is refused for any address that is not a loopback one, the certificate of an `https`
server is verified with the trust store of the JVM and this cannot be disabled, and a path (`/management`) in the URL is
ignored.

The option is never silently skipped: if the server does not answer, or is not a standalone server in normal mode, the
scan fails with exit code 1 **before** anything is looked up or written. A server that is not the one of the SBOM (another
version, or other deployments than the ones of an installation) is a warning, as the modules would then be matched to the
wrong components. Nothing is changed on the server, and nothing is cached.

```bash
wildfly-antenna /opt/wildfly --management-url
wildfly-antenna server-bootable.jar --management-url=http://localhost:19990
wildfly-antenna sbom.cdx.json --management-url=https://server.example.org:9993
```

### Findings table

```
COMPONENT VERSION [SHADED IN] [OWNER] CVE SEVERITY [EPSS KEV] FIXED IN
```

- `SHADED IN` appears when a vulnerable component is nested in another one, as the libraries a client jar bundles
  or the npm packages of a web console. It names the component it is nested in, and is `-` for a component of the top
  level. The same library can be both at the top level and shaded in another component: both are listed, as updating
  the top level library does not update the copy.
- `OWNER` appears when the SBOM has an application (a deployment, or components packaged with a server, as in a
  bootable JAR). It is `application`, `server` or `runtime` (the JVM), `-` when the SBOM does not tell, and the rows are
  sorted by owner, the application first. A line by owner follows the summary and says how its findings are fixed: by
  upgrading the dependencies in the application, by updating the server. See the
  [specification](specification.md#25-ownership-server-and-application).
- `SHADED IN` and `COMPONENT` keep the end of a name that is too long for `--width`, `...` replaces its beginning.
- `EPSS` appears with `--epss` and `KEV` with `--kev`, when data was found. `EPSS` is the probability of
  exploitation, as a percentage.
- With `--nvd-fallback`, a finding found through NVD is listed, and a "Lower confidence" line below the table explains
  that these were matched by CPE and not by exact package and version.
- The JVM is listed as a component named `jvm:<vendor>`, with its version, and no `FIXED IN` for a community build (the
  source does not give one). A JVM that cannot be scanned, or whose version does not exist, is reported by a warning
  (in red on a terminal), never as clean. The findings of a community build (`temurin`, `openjdk` for any other build of
  OpenJDK: Zulu, Corretto, ...) are those of the OpenJDK source: a fix a vendor made in its own build is not known, see
  [the limits](jvm.md#45-limits-specific-to-the-build). A running JVM of another vendor is scanned as `openjdk`;
  Semeru, OpenJ9 and GraalVM are not (warning), and `--jvm semeru:...` is an error. A running Red Hat
  build of OpenJDK is not scanned either (warning), `java -version` does not give the version of its package: use
  `--jvm redhat:<version of the package>`.

The vulnerabilities of a component are ordered from the most severe to the least severe. Below the table, a summary in the style of `osv-scanner`: the packages affected (a package is counted once, whatever
its copies, shaded or not), the vulnerabilities by severity, and how many vulnerabilities have a fixed
version. The severity of a vulnerability is its highest rating.

```
Total 5 packages affected by 7 known vulnerabilities (0 Critical, 1 High, 6 Medium, 0 Low, 0 Unknown).
4 vulnerabilities can be fixed.
```

On a terminal the output is colored: the header is bold, and the severity is red (critical in bold, high), yellow
(medium) or cyan (low). `KEV` is bold red, and the component a copy is shaded in is magenta. The counts of the summary take the color of their
severity. There is no color when the output is redirected to a file or a pipe, or when `NO_COLOR` is set.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | The scan completed. Vulnerabilities found do not change the exit code. |
| 1 | Invalid input: the file or directory is missing, has no SBOM, or is not a valid CycloneDX document. Also an unreadable file. With `--management-url`, an invalid URL, or a server that does not answer. |

## Cache

Answers are kept in `~/.wildfly-antenna-cache`, one file per answer.

- OSV answers expire after 24 hours (`--cache-max-age`), so a vulnerability published after a first scan is
  seen by the scan of the next day. The advisory documents, which rarely change, are kept 7 times longer.
- When a service cannot be reached, the expired copy is used with a warning, rather than reporting nothing.
- KEV, EPSS and NVD answers are kept 24 hours (when requested).
- The suppression rules are fetched at every scan. The last copy is used if the URL is not reachable.

## Timings

The first scan of a distribution makes many requests. Later scans are served from the cache.

| Scan | Cold | Warm |
|---|---|---|
| OSV only (default) | depends on the number of components, the requests run in parallel | seconds |
| With `--nvd-fallback`, no key | about 7 minutes for 63 lookups (WildFly manifest), the NVD limit is 5 requests per 30 seconds | NVD answers are cached 24 hours |
| With `--nvd-fallback`, with `NVD_API_KEY` | at least 0.7 s per NVD lookup, about 35 s measured for 45 lookups | NVD answers are cached 24 hours |

## Troubleshooting

| Symptom | Cause and action |
|---|---|
| "No META-INF/sbom/sbom.cdx.json or ... found" for a JAR | The JAR has no SBOM at that place. Only these two entries are read. |
| A new CVE is not reported | The OSV answer is cached for 24 hours. Run with `--no-cache` or a smaller `--cache-max-age`. |
| Warnings about an unreachable service | The scan continues with the cached copy, or without that source. Use `-v` to see which. |
| The scan with `--nvd-fallback` seems stuck | NVD is rate limited. Set `NVD_API_KEY`, or wait. |
| "--management-url took ... as its value" | The value of the option is optional, so `--management-url /opt/wildfly` reads the path as the URL. Give the SBOM first, or write `--management-url=URL`. |
| "Cannot reach the management interface" | The server is not running at that URL, or does not accept the connection. Check the port (`9990` by default, `9993` for `https`). |
| "http is only accepted for a loopback address" | Use `https` for a server on another host, so the credentials and the answers are not sent in clear text. |
