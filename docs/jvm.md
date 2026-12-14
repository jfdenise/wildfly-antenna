# JVM vulnerabilities

This document specifies how `wildfly-antenna` scans the **JVM** a server runs on, in addition to its components. Both
cases are implemented: the community builds (section 4) and the Red Hat build of OpenJDK 21 and later (section 5).
Section 8 lists what is not decided. The existing behaviour is in [specification.md](specification.md).

## 1. Scope

The JVM is not a component of the SBOM, so it is scanned **by itself**, not from the SBOM. It is reported as one extra
row (a pseudo component) in the findings table, and in the enriched SBOM when there is one.

**The JVM scan is on by default** for an SBOM, an installation directory or a bootable JAR. Which JVM:

- **By default, the JVM that runs the scanner** (`java.vendor`, `java.version` system properties). The scan states which
  JVM it used, so that a user who scans a server meant for another JVM sees it.
- **`--jvm VENDOR:VERSION`** scans the JVM the user says the server runs on, for example `--jvm temurin:21.0.7`.
- **`--no-jvm`** disables the JVM scan. It cannot be combined with `--jvm` (error, exit code 1).
- **`--manifest`** scans channel manifests, not a server: no JVM is scanned unless `--jvm` is given.

Nothing is executed and no directory is read: the JVM is described by a vendor and a version.

## 2. The `--jvm` value

`VENDOR:VERSION`, nothing else (no `JAVA_HOME`).

| Part | Accepted | Examples |
|---|---|---|
| `VENDOR` | A name from the list below, case insensitive | `temurin`, `redhat` |
| `VERSION` | The OpenJDK version of the JVM, as printed by `java -version`: `MAJOR[.MINOR[.UPDATE[...]]]`, or the legacy `8uNNN` and `1.8.0_NNN` of Java 8 | `21.0.7`, `17.0.16`, `11.0.31`, `8u452`, `1.8.0_452`, `25` |

Vendors:

| Value | Meaning | Case |
|---|---|---|
| `temurin` (alias `adoptium`) | Eclipse Temurin | community |
| `redhat` | Red Hat build of OpenJDK | Red Hat |

Every other vendor is **not supported**: Oracle JDK, Zulu, Corretto, Microsoft, Liberica, SapMachine, jdk.java.net
builds (`--jvm zulu:21.0.7` is an error), and IBM Semeru Runtimes, Eclipse OpenJ9 and GraalVM (section 4.6). The Temurin
VDR is the data of Temurin: another vendor can ship a version number or a build that is not a Temurin one, and nothing
tells whether it exists or is affected.

For `redhat`, `VERSION` is **not** the one of `java -version` but the full version of the package, `21.0.13.1.2`, with
an optional build, `21.0.13.1.2-1.0`, and only 21 and later are accepted (section 5.1).

A wrong value is an error (exit code 1) that **lists the accepted forms**, for example:

```
Invalid --jvm value 'java21'. Expected VENDOR:VERSION.
  VENDOR  one of: temurin, redhat
  VERSION the output of 'java -version', e.g. 21.0.7, 17.0.16, 11.0.31, 8u452, 25
          for redhat the version of the package, e.g. 21.0.13.1.2 or 21.0.13.1.2-1.0 with the build
Examples: --jvm temurin:21.0.7   --jvm redhat:21.0.13.1.2   --jvm temurin:17.0.16
```

The same message is used for an unknown vendor (`--jvm acme:21.0.7`) and for a version that is not a version
(`--jvm temurin:lts`). A feature release the sources do not cover (section 3) is **not** an error, it is reported as
"not scanned" (section 7).

**Default JVM.** The vendor of the running JVM (`java.vendor`) is mapped to the table above (`Eclipse Adoptium` to
`temurin`, `Red Hat, Inc.` to `redhat`). Any other vendor is not an error: the JVM is **not scanned**, with a warning
saying that its vendor is not supported.

## 3. Two cases

The vendor decides the case. They do not use the same data, like the upstream and downstream components of an SBOM.

| | Community build | Red Hat build of OpenJDK |
|---|---|---|
| Vendors | `temurin` | `redhat` |
| Who says a CVE applies | The OpenJDK project, through the Temurin VDR | Red Hat, per product stream (CSAF VEX) |
| Fix is expressed as | An OpenJDK update release, `21.0.14` | A Red Hat build, `21.0.13.1.2-1.0`, which can backport |
| Source | Temurin VDR (Adoptium) | Red Hat Security Data and VEX |

A community JVM never gets Red Hat data, and a Red Hat JVM never gets the community result: Red Hat backports fixes and
ships its own builds, so the community version number does not tell what is fixed.

## 4. Community case: the Temurin VDR

### 4.1 Source

The Adoptium project publishes a CycloneDX **Vulnerability Disclosure Report** of the OpenJDK vulnerabilities:
`https://github.com/adoptium/temurin-vdr-generator`. It is generated from the OpenJDK Vulnerability Group advisories
(`https://openjdk.org/groups/vulnerability/advisories/`), enriched with the NVD description and ratings of each CVE. It
replaces parsing the advisory pages. Checked on 2026-12-14, on the release `temurin-vdr-08-12-2026-48056159636`:

- **Format**: CycloneDX 1.4 JSON, 617 KB, 263 `vulnerabilities` for 262 distinct CVEs, from 2019/04/16 to 2026/11/17
  (every advisory, out-of-cycle ones included).
- **Every vulnerability** has `id`, `description` (from NVD), `published`, `ratings` and one `affects` entry,
  always the same `ref`, `pkg:github/openjdk/jdk`, with a version range in the Package URL `vers` syntax:
  `vers:generic/11.0.27|17.0.15|21.0.7|24.0.1|8u452`. It lists, for each feature release of the CVE, **the last
  affected version**, never a fixed version.
- **Ratings**: `OpenJDK Vulnerability` (the score of the advisory, always present), and the ones of NVD (`nvd@nist.gov`,
  `secalert_us@oracle.com` and CNAs) with their vector.
- **Releases**: GitHub Releases of the repository, immutable, one at least per week (6 in the 3 weeks before the check),
  the asset name contains the date and the run: `temurin-vdr-DD-MM-YYYY-<run_id>.json`. **One file covers every JDK
  version**: the release does not depend on the JVM scanned.
  `https://github.com/adoptium/temurin-vdr-generator/releases/latest` answers `302` with `Location` ending in the tag
  of the last release, and the asset is at `.../releases/download/<tag>/<tag>.json` (checked: `200`).

OSV.dev has no community OpenJDK package and NVD has no CVE for `eclipse:temurin` (0 for any version): measured on
Temurin 21.0.7, NVD (`oracle:jdk:21.0.7`) finds 6 CVEs, 2 of which are not JDK ones, against 11 for the advisories.
NVD lists exact quarterly versions, and the advisories say "and earlier". NVD is not used.

### 4.2 Rule

For a JVM of feature release `N` and version `V`, a CVE of the VDR is a finding when its range has a version `LAST_N` of
release `N` and **`V` is lower than or equal to `LAST_N`**. A CVE with no version of release `N` is not a finding.

Checked against the advisories on Temurin 21.0.7, with the VDR limited to the advisories up to 2026/01/20: the 11 CVEs
found are the 11 that the HTML tables of the advisories give. With the whole VDR, 21.0.7 has 80 findings (60 for
11.0.31).

**Version comparison.** Numeric segments: `21.0.13.0.3` is above `21.0.13`, which is above `21.0.12.1`. `8u512` is
`8.0.512` and `1.8.0_512` the same, a missing segment is `0` (`25` is `25.0.0`). The feature release is the first
segment, `8` for `8uNNN`.

**Fixed in.** The VDR does not say, so the `FIXED IN` column shows `-`. The last affected version of the release is not
a fix, and a guess would be wrong for out-of-cycle releases (section 8). The advisory date is in the finding.

### 4.3 Data kept

CVE id, description, `published`, the `OpenJDK Vulnerability` rating and the NVD ratings, with their vector. The ratings
are given, never computed. The advisory page of the OpenJDK rating (`.../advisories/YYYY-MM-DD`) is kept as the
advisory reference of the finding, and the NVD page as its source.

### 4.4 Limits of the source

- **No lower bound.** `LAST_N` is the last affected version, so every older version of the release is reported, even one
  older than the vulnerable code. A CVE introduced in a later update would be a false positive on an older JVM. The VDR
  does not say, and there is no way to tell from it.
- **A release not in the VDR.** A feature release no CVE lists (`22`, `23`, `24` after a few updates, `26` before its
  first advisory) has no data: the JVM is **not scanned** (section 7), it is not reported clean.
- **One CVE has no range**: `CVE-2020-14803` is in the VDR twice, the second entry without `versions`. An entry without
  range is ignored, it is the one of the CVE with a range that counts.
- **No component.** The VDR does not say which component (`hotspot`, `security-libs`, ...) a CVE is in.
- **Temurin only.** The Temurin VDR is the data of Temurin, so only `temurin` (alias `adoptium`) uses it. The other
  OpenJDK vendors are not supported (section 2): nothing says whether a version number or a build of theirs exists or
  matches the OpenJDK one.
- **The VDR cannot tell whether a version exists.** It only gives the last affected version of each CVE, never the list
  of the releases, so `temurin:21.0.77` compared with it would come out clean, and an invented low version would get
  every CVE. The version is therefore checked against the list of the releases (section 4.7) before the VDR is used.
- **Dependency on a project.** The report is maintained by Adoptium, its availability and its schema (`vers`) are the
  ones of that repository.

### 4.5 Limits specific to the vendor

The scan answers one question: *is this version of the OpenJDK source affected, according to the OpenJDK advisories?*

- **Patches by Adoptium are not known.** Temurin can fix a CVE in its own build **before** the OpenJDK update that
  carries the fix (an out-of-cycle build). The scan only compares the version number, so it **reports the CVE although
  the build is fixed**: a false positive. The reverse does not happen.
- **A Temurin specific CVE is not reported.** A vulnerability in what Adoptium adds (packaging, installers) is not in the
  OpenJDK advisories.
- **The version to give is the OpenJDK one.** `--jvm` takes the OpenJDK version of `java -version` (`21.0.7`). An extra
  trailing segment compares as a newer update, so it can make the JVM look fixed.
- **Only the Red Hat build of OpenJDK has its own source** (section 5), because Red Hat publishes machine readable
  data per product stream, with the builds that carry the fixes.

**How to read a result.** A finding means *the OpenJDK source of that version is affected*. No finding means no OpenJDK
advisory lists that version, not that the build is free of vulnerabilities.

### 4.6 Not supported: IBM Semeru Runtimes, Eclipse OpenJ9 and GraalVM

IBM Semeru Runtimes are built from the OpenJDK class libraries and the **Eclipse OpenJ9** VM, not HotSpot. They are a
limitation, not a vendor of the table in section 2:

- **`--jvm semeru:...`, `openj9:...`, `ibm:...` and `graalvm:...` are an error** (exit code 1) saying they are not
  supported.
- **When the JVM running the scanner is OpenJ9 or GraalVM** (`java.vendor` or `java.vm.name` names it), it is **not
  scanned**, with a warning. It is not scanned as `openjdk`: the HotSpot result would be wrong for it (HotSpot only CVEs
  do not apply to OpenJ9, and OpenJ9 CVEs are missing).

**Why.** A Semeru JVM needs the OpenJDK CVEs of its class libraries **filtered** by what applies to OpenJ9, and the OpenJ9
CVEs, and no source provides both as data a scanner can read. Checked on 2026-12-14:

| Source | Finding | Verdict |
|---|---|---|
| NVD, CPE `cpe:2.3:a:eclipse:openj9` | 145 versions in the CPE dictionary, 23 CVEs (2018 to 2026). The Eclipse Foundation is the CNA. | OpenJ9 only (the VM), half of the answer. |
| NVD, CPE `oracle:openjdk` or `oracle:jdk` | Exact quarterly versions, non-JDK CVEs mixed in (see 4.1). | Not usable (see 4.1). A Semeru version (`21.0.13.0`) is not an OpenJDK one. |
| OSV.dev | No `eclipse-openj9/openj9` package: the queries by GIT package and by purl answer `{}`. | Nothing. |
| GitHub security advisories of `eclipse-openj9/openj9` | Listed by the GitHub REST API (for example `GHSA-q393-vr4c-969r`, `CVE-2026-6918`). | OpenJ9 only, and the API is limited to 60 requests per hour without a token. |
| IBM Semeru consolidated advisory (each OpenJDK and OpenJ9 CVE mapped to the Semeru fix version, HotSpot only CVEs marked "not applicable") | A page on ibm.com. No JSON, CSAF or VEX feed was found: the URLs tried answered 404, or an HTML page. | The authoritative one, but HTML with no stable machine readable format. Not used. |

Without a data feed for the IBM table, a result would be either the HotSpot result (false positives for HotSpot only
CVEs, OpenJ9 CVEs missing) or the OpenJ9 CVEs of NVD alone (class library CVEs missing). Neither is reported as a result.

**What would make it possible.** A JSON, CSAF or VEX document from IBM mapping each CVE to the Semeru fix versions, with
the HotSpot only CVEs marked not applicable. The rule would then be the one of the Red Hat case (section 5): the vendor
data is authoritative, the fixed versions are the Semeru ones, and the OpenJ9 CVEs come from the same table.

### 4.7 The version must exist

A version that was never released is not scanned: the result would be meaningless, clean or not, so the JVM gets a
warning (section 7) and **no findings**, it is never shown as clean. The release (`21` in `21.0.13`) must be a Temurin
one, whatever it is (`temurin:2` and `temurin:9` are refused, `8` and `11` are known). The full version is checked from
17 on, the older releases (8, 11) are not: their notations (`8u452`, `1.8.0_452-b09`) differ.

- **Temurin.** The Adoptium API lists the releases of a feature release,
  `https://api.adoptium.net/v3/info/release_versions?release_type=ga&page_size=100&sort_order=DESC&version=[21,22)`
  (checked on 2026-12-14: 17 versions for 21, 8 for 25, gzip compressed, a few hundred bytes). The `openjdk_version`
  field, `21.0.13.1+2-LTS`, is the notation of `java -version`: its numbers are compared with the version of the JVM,
  all of them (`21.0.13.1` is not `21.0.13`). When the JVM gives a build, `temurin:21.0.13.1+2`, it must be the build of
  that version (`21.0.13.1+100` is refused, so is `21.0.13.1+9`, the build of `21.0.13`). Without a build, any build of
  the version is accepted. The suffix (`-LTS`) is not compared. The `semver` field encodes the extra
  numbers in the build number (`21.0.13+100000002`), it is not used. Only the general availability releases are listed,
  not the early access ones.
- **Red Hat.** There is no public list of the releases of the package. The builds the VEX documents give as fixing a
  vulnerability of the release are the known ones (`21.0.11.0.10`, `21.0.13.1.2`, ...): every update of the Red Hat
  build of OpenJDK fixes some, so this is nearly the complete list. An update that fixed no CVE is not in it, the
  version of such an update would be refused. When the documents give no build of the release the version is accepted.
  The five numbers must be one of a fixed build. When the JVM gives its build, `redhat:21.0.13.0.9-4`, it must be one of
  the builds of these numbers (`21.0.13.0.9-3.0` and `21.0.13.0.9-4` exist, `-7` does not, and the build of another
  version does not count); `-3` and `-3.0` are the same build. Without a build, any build of the numbers is accepted.
- **Display.** On a terminal the warning is printed in red, so that a mistyped version is not missed. Redirected, or
  with `NO_COLOR`, it is plain text.
- **Adoptium unreachable.** The last copy of the list is used, with a warning. With no copy the JVM **is scanned**, with
  a warning that its version could not be checked: the data of the vulnerabilities is what the scan needs, and the
  check is only a guard against an error in the option.

## 5. Red Hat build of OpenJDK case

Red Hat tracks OpenJDK per **product stream**, with its own VEX and Security Data. Checked on 2026-12-14:

- VEX product ids: `openjdk-<n>:java-<n>-openjdk-portable/...` with the streams `openjdk-1.8`, `openjdk-11`, `openjdk-17`,
  `openjdk-21`, and the Windows variants `openjdk-<n>::windows`.
- CPEs in the VEX: `cpe:/a:redhat:openjdk:1.8`, `:11`, `:17`, `:21`, and `cpe:/a:redhat:openjdk_els:11` for the extended
  life support stream (`openjdk-11.els`).
- Fixed entries are RPM or archive builds, for example `java-21-openjdk-1:21.0.13.1.2-1.2.el9`.
- `https://access.redhat.com/hydra/rest/securitydata/cve.json?package=java-21-openjdk` lists the CVEs and the builds
  affected or fixed.

**Rule (proposed).** The same downstream path as the Red Hat components of an EAP SBOM: Hydra package search for
`java-<n>-openjdk`, then the CSAF VEX of each CVE, matched on the stream `cpe:/a:redhat:openjdk:<n>`. The VEX state is
authoritative: `fixed` and `known_not_affected` mean no finding, `known_affected` and `under_investigation` are reported
with their analysis state. **The match is on the exact stream, not on the major of a product CPE**: the bug found in the
EAP comparison (an 8.0 entry applied to an 8.1 image) must not be repeated (`openjdk-17` entries are never applied to a
21 JVM).

## 6. Findings

One pseudo component per scan, type `platform`, purl `pkg:generic/<vendor>/openjdk@<version>`, so that it has a
`bom-ref` for `affects`. It is added to the enriched SBOM only when a vulnerability affects it. In the table the
component is named `jvm:<vendor>` with the version in the `VERSION` column. The detection property of the vulnerability
is `wildfly-antenna:detection = openjdk-vdr` (community) or the Red Hat VEX properties (Red Hat). `ANALYSIS` appears
for a Red Hat JVM, like for a downstream component.

A CVE the scan already found on a component (OSV) is **not listed twice**: the JVM is added to the components it
affects. Suppressions apply to the JVM findings as to the others (WildFly SBOMs only).

The scan prints the JVM it scanned and the release of the VDR it used, for example
`JVM: temurin:21.0.7, community build, 80 vulnerabilities (temurin-vdr-08-12-2026-48056159636)`.

## 7. Failure behaviour

Same as the other sources: the VDR is cached, and an unreachable GitHub falls back to the stale copy, then to nothing,
with a warning. The JVM scan never fails the scan of the components, except an invalid `--jvm` value, which is an error
before anything is scanned.

A JVM that cannot be scanned (feature release no CVE of the VDR lists, VDR unreachable and not cached, Red Hat unreachable,
version that does not exist, section 4.7) is reported by one warning, for example `JVM temurin:21.0.12.5 not scanned:
21.0.12.5 is not a version of Eclipse Temurin 21 known to Adoptium, check the version (see 'java -version')`, and it is
**never** shown as clean.

**Getting the VDR.** The tag of the last release is read from the `Location` of the `releases/latest` redirect (the
redirect is not followed), then `<tag>.json` is downloaded over HTTPS. The checksum asset is not verified. The GitHub REST API is not
used, so its limit of 60 unauthenticated requests per hour per IP address (58 left at the check) does not apply. The
scanner prints the release it used (`temurin-vdr-08-12-2026`).

Cache: bucket `openjdk_vdr`, the VDR reduced to what is used (id, description, published, ratings, `vers` range), keyed
by the tag of the release. The latest release is looked up again after `--cache-max-age` (24 hours), a release
already downloaded is never downloaded again since it is immutable.

Cache: bucket `openjdk_releases`, the `openjdk_version` strings of a feature release, keyed by the feature release,
looked up again after `--cache-max-age` (24 hours).

## 8. Open questions

1. **Maven plugin.** `--no-jvm` exists, since the scan is on by default and changes the reference result. The Maven
   plugin runs in the build JVM, which is not necessarily the server's JVM: the plugin should take the JVM from its
   configuration, or skip the scan. Not done.
2. **Red Hat build number.** `--jvm redhat:21.0.13` has no build, and VEX `fixed` entries are builds. Options: the version
   of the RPM (`21.0.13.1.2`) with the build as an optional third part (`redhat:21.0.13.1.2-1.1`), or the stream only,
   reporting the CVEs that the VEX still marks `known_affected` for it. The format of the `java -version` of a Red Hat
   JVM has not been observed.
3. **False positives of "and earlier"** (4.4). To measure on the 4 JVMs of this machine (Temurin 11.0.31, 17.0.16, 21.0.7,
   25), for example against the CVEs NVD lists for the same versions.
4. **Fixed in.** `> LAST_N` is the only exact statement. The fixed version could be derived as the next update after
   `LAST_N`, but an out-of-cycle release (`21.0.12.1`) makes that a guess.
5. **Is it part of the `main` docs.** The Red Hat case belongs to the `eap-doc` branch like the other Red Hat
   documentation. The `main` docs would carry the community case only.
6. **IBM Semeru, OpenJ9, GraalVM and other vendors.** Not supported, see 4.6. Semeru needs a machine readable IBM
   advisory (or a parsed HTML page, which is fragile). To check again with IBM.
7. **Limits of github.com itself.** GitHub documents no limit for the `releases/latest` redirect or for a release asset,
   so a build server with no cache is expected to work, but this was not stress tested. Without the cache, each scan
   downloads about 600 KB.
