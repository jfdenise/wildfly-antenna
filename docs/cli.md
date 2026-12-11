# Command line

How to run `wildfly-cve-scanner`. What it reports, and from which source, is in [specification.md](specification.md).

## Build

Requires Java 17 or later and Maven.

```bash
mvn -q install
```

This builds one executable jar:

```
cli/target/wildfly-cve-scanner-cli-1.0.0.Final-SNAPSHOT.jar
```

The examples below use `wildfly-cve-scanner` for `java -jar cli/target/wildfly-cve-scanner-cli-1.0.0.Final-SNAPSHOT.jar`:

```bash
alias wildfly-cve-scanner='java -jar cli/target/wildfly-cve-scanner-cli-1.0.0.Final-SNAPSHOT.jar'
```

## Usage

```
wildfly-cve-scanner [OPTIONS] <SBOM | DIR | JAR>
wildfly-cve-scanner [OPTIONS] --manifest <GA[V]>[,<GA[V]>...]
```

The input is one of:

| Input | Example | What is read |
|---|---|---|
| SBOM | `sbom.cdx.json` | The CycloneDX JSON file. |
| Compressed SBOM | `sbom.cdx.json.gz` | Same, gzip is detected from the content or the `.gz` name. |
| Installation directory | `/opt/wildfly` | `sbom.cdx.json`, else `sbom.cdx.json.gz`, at the root. |
| Bootable JAR | `server-bootable.jar` | `META-INF/sbom/sbom.cdx.json`, else `.gz`. |

The scan prints a findings table and writes the enriched SBOM.

With `--manifest`, the input is instead one or more WildFly channel manifests, given by their Maven coordinates
`groupId:artifactId:version`, or `groupId:artifactId` for the latest final version (no Alpha, Beta, CR or SNAPSHOT). They are resolved with the Maven settings of the user (else Maven Central and the Red Hat,
JBoss and Spring repositories), the manifests they require are scanned too, and every stream with a fixed version is scanned
as a Maven component. No SBOM is written, only the findings table is printed. `--output` cannot be used with it.

## Options

| Option | Default | Description |
|---|---|---|
| `--manifest GA[V]` | | Scan the streams of a channel manifest, for example `org.wildfly.channels:wildfly:42.0.1.Final`. Without version, the latest final one. Repeatable or comma separated. Replaces the SBOM argument. |
| `-o`, `--output FILE` | see [Output](#output) | Where to write the enriched SBOM. Not with `--manifest`. |
| `--cpe CPE` | from the SBOM | Product CPE of the Red Hat build, for example `cpe:/a:redhat:jboss_enterprise_application_platform:8.1`. |
| `--suppressions FILE\|URL` | the WildFly rules on GitHub | Suppression rules. Applied to WildFly only. |
| `--no-suppressions` | | Do not apply suppression rules. |
| `--kev` | off | Add whether each CVE is in the CISA Known Exploited Vulnerabilities catalog. |
| `--epss` | off | Add the FIRST EPSS probability of exploitation of each CVE. |
| `--nvd-fallback` | off | Query NVD for upstream components OSV found nothing for. |
| `--cpe-mappings FILE\|URL` | bundled mapping | Maven artifact to CPE mapping used by `--nvd-fallback`. |
| `--cache-dir DIR` | `~/.wildfly-cve-scanner-cache` | Directory of the response cache. |
| `--no-cache` | | Do not read or write the cache. |
| `--workers N` | `20` | Number of parallel lookups. Red Hat may answer HTTP 403 when it gets too many requests: the scanner retries, and warns if some lookups stay refused. Use fewer workers then. |
| `--timeout SECONDS` | `30` | Timeout of each HTTP request. |
| `--width N` | `120` | Width of the findings table. Longer cells are truncated. |
| `-v`, `--verbose` | | Print the progress of the scan. |
| `-h`, `--help` | | Show the help. |
| `-V`, `--version` | | Show the version. |

Environment variable:

| Variable | Description |
|---|---|
| `NVD_API_KEY` | NVD API key. Used by `--nvd-fallback` only. Reduces the delay between NVD requests from 6.5 s to 0.7 s. It cannot be passed as an option. |

## Examples

Scan a WildFly channel manifest (and the `wildfly-ee` manifest it requires), nothing is written:

```bash
wildfly-cve-scanner --manifest org.wildfly.channels:wildfly:42.0.1.Final
```

Scan the latest final version of the manifest, and of the manifests it requires if they are given without version:

```bash
wildfly-cve-scanner --manifest org.wildfly.channels:wildfly
```

Scan a WildFly SBOM. The WildFly suppression rules are fetched and applied:

```bash
wildfly-cve-scanner sbom.cdx.json
```

Scan a JBoss EAP SBOM. No suppression is applied, and Red Hat data settles the findings of the Red Hat built
components:

```bash
wildfly-cve-scanner eap-sbom.cdx.json
```

Scan an installation, and a bootable JAR:

```bash
wildfly-cve-scanner /opt/wildfly
wildfly-cve-scanner server-bootable.jar
```

Choose the output file:

```bash
wildfly-cve-scanner sbom.cdx.json -o result/sbom.scanned.cdx.json
```

Add the NVD fallback, with a key:

```bash
export NVD_API_KEY=<your key>
wildfly-cve-scanner server-bootable.jar --nvd-fallback
```

Without a key the fallback still works, but see [Timings](#timings).

Use your own suppression rules, from a file or a URL, or none:

```bash
wildfly-cve-scanner sbom.cdx.json --suppressions ./my-suppressions.yaml
wildfly-cve-scanner sbom.cdx.json --suppressions https://example.org/suppressions.yaml
wildfly-cve-scanner sbom.cdx.json --no-suppressions
```

Use your own CPE mapping for the NVD fallback:

```bash
wildfly-cve-scanner sbom.cdx.json --nvd-fallback --cpe-mappings ./cpe-mappings.yaml
```

The file has this format. A trailing `*` is a prefix, and the longest match wins:

```yaml
mappings:
  "org.apache.kafka:kafka-clients": "apache:kafka"
  "org.jboss.resteasy:resteasy-core": "redhat:resteasy"
```

Add the CISA KEV and FIRST EPSS exploit data, each one can be used alone:

```bash
wildfly-cve-scanner sbom.cdx.json --kev --epss
```

Override the product CPE of the Red Hat build, or scan without the cache:

```bash
wildfly-cve-scanner sbom.cdx.json --cpe cpe:/a:redhat:jboss_enterprise_application_platform:8.1
wildfly-cve-scanner sbom.cdx.json --no-cache
```

## Output

### Enriched SBOM

The default file is written next to the input, named after it:

| Input | Default output |
|---|---|
| `sbom.cdx.json` | `sbom.enriched.cdx.json` |
| `sbom.cdx.json.gz` | `sbom.enriched.cdx.json` |
| `server-bootable.jar` | `server-bootable.enriched.cdx.json` |
| `/opt/wildfly` | `sbom.enriched.cdx.json`, in the current directory. Nothing is written inside the installation. |

The file is CycloneDX JSON. Its content is described in the [specification](specification.md#7-output).

### Findings table

```
COMPONENT VERSION CVE SEVERITY [EPSS KEV] FIXED IN [ANALYSIS]
```

- `EPSS` appears with `--epss` and `KEV` with `--kev`, when data was found. `EPSS` is the probability of
  exploitation, as a percentage.
- `ANALYSIS` appears when the SBOM has Red Hat built components. It is the Red Hat assessment: `resolved`,
  `not_affected` or `in_triage`.
- With `--nvd-fallback`, a finding found through NVD is listed, and a "Lower confidence" line below the table explains
  that these were matched by CPE and not by exact package and version.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | The scan completed. Vulnerabilities found do not change the exit code. |
| 1 | Invalid input: the file or directory is missing, has no SBOM, or is not a valid CycloneDX document. Also an unreadable file. |

## Cache

Answers are kept in `~/.wildfly-cve-scanner-cache`, one file per answer.

- OSV and Red Hat answers **never expire**. A vulnerability published after a first scan is not seen until you pass
  `--no-cache` or delete the directory.
- KEV, EPSS and NVD answers are kept 24 hours (when requested).
- The suppression rules are fetched at every scan. The last copy is used if the URL is not reachable.

## Timings

The first scan of a distribution makes many requests. Later scans are served from the cache.

| Scan | Cold | Warm |
|---|---|---|
| OSV only (default) | depends on the number of components, the requests run in parallel | seconds |
| With `--nvd-fallback`, no key | about 5 minutes for 48 lookups, the NVD limit is 5 requests per 30 seconds | NVD answers are cached 24 hours |
| With `--nvd-fallback`, with `NVD_API_KEY` | at least 0.7 s per NVD lookup | NVD answers are cached 24 hours |

## Troubleshooting

| Symptom | Cause and action |
|---|---|
| "No META-INF/sbom/sbom.cdx.json or ... found" for a JAR | The JAR has no SBOM at that place. Only these two entries are read. |
| A new CVE is not reported | The OSV answer is cached. Run with `--no-cache`. |
| Suppressions are not applied | At least one component is a Red Hat build, so the SBOM is treated as EAP. This is intended. |
| Warnings about an unreachable service | The scan continues with the cached copy, or without that source. Use `-v` to see which. |
| The scan with `--nvd-fallback` seems stuck | NVD is rate limited. Set `NVD_API_KEY`, or wait. |
