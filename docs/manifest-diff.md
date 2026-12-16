# Manifest and Vulnerability Diffing

This document explains vulnerability diffing between WildFly releases and channel manifests, why it is needed, and the
key questions it answers.

---

## 1. Overview

A standard vulnerability scan evaluates a single target (an SBOM, an installation, or a channel manifest) and reports its
current findings. While essential, a single-version scan only shows **residual risk**—the vulnerabilities that still remain.
It cannot show the **security delta** resulting from moving from one version to another.

**Vulnerability diffing** compares two releases (such as WildFly 42.0.0.Final and WildFly 42.0.1.Final, or two channel manifests) by scanning
both against the current, live vulnerability databases (OSV, Red Hat VEX, NVD) and calculating the difference:
what was **fixed**, what was **introduced**, and what remains **unresolved**.

---

## 2. Why Single-Version Scans Miss the Delta

Tracking security fixes through changelogs or single scans does not work reliably due to how vulnerabilities are disclosed:

1. **CVEs are assigned retroactively.** A component upgrade is often merged as a routine bug fix or maintenance update.
   Months later, a CVE is published declaring earlier versions vulnerable and the new version fixed.
2. **Fixed CVEs leave no trace in the new scan.** Scanning the new release only reports what is still broken. The
   vulnerabilities that were successfully fixed by upgrading dependencies are absent from the report.
3. **Upgrade regressions are invisible without comparison.** A component bump might fix an older flaw while pulling in a
   newer version that has freshly disclosed issues.

Evaluating both the baseline and the target manifest against live advisory feeds captures the true security impact at any
point in time.

---

## 3. Key Questions Answered by Diffing

A manifest diff answers questions that cannot be answered by scanning a single release:

* **"Does upgrading from WildFly 42.0.0.Final to 42.0.1.Final protect me from CVE-2026-XXXX?"**
  Identifies whether a newly published CVE affecting the old release was resolved by the component upgrades in the new
  release.

* **"What security vulnerabilities were resolved by upgrading to this release?"**
  Produces the list of all CVEs eliminated between two versions, mapping each fix to the component transition (e.g.
  `io.undertow:undertow-core` `2.3.10.Final` -> `2.3.13.Final`).

* **"Did upgrading our dependencies introduce any new vulnerabilities?"**
  Surfaces any newly introduced CVEs brought in by updated libraries or newly added feature-packs before releasing.

* **"Which component updates actually delivered security value?"**
  Distinguishes routine version bumps from those that resolved active CVEs.

* **"What is the security justification for upgrading?"**
  Provides clear, evidence-based metrics for operations teams, users, and auditors on why moving to the newer release
  improves their security posture.

---

## 4. Usage

To compare two releases, run the `diff` subcommand with `--baseline` and `--target`, here with two channel manifests:

```bash
wildfly-antenna diff --baseline org.wildfly.channels:wildfly:39.0.0.Final --target org.wildfly.channels:wildfly:42.0.1.Final
```

Each side is independently either channel manifests (Maven coordinates), or one CycloneDX SBOM, installation directory or
bootable JAR. A value naming an existing file or directory is read as an SBOM, else it is a manifest, so the sides can be
mixed, for example to check what changes between a release and the server you run:

```bash
wildfly-antenna diff --baseline org.wildfly.channels:wildfly:42.0.1.Final --target /opt/wildfly
wildfly-antenna diff --baseline old/sbom.cdx.json --target new/sbom.cdx.json
```

Components are matched by their name, so an SBOM and a manifest compare on `groupId:artifactId`. A side cannot mix an SBOM
and manifests.

A manifest lists every stream a release can provide, not what a server contains. When a manifest is compared with an SBOM,
an installation or a bootable JAR, its streams are therefore trimmed to the `groupId:artifactId` the SBOM contains
(components shaded into another one included), so that the diff does not report vulnerabilities of artifacts the server
does not ship. Two manifests, or two SBOMs, are compared as they are.

A manifest does not describe the copies shaded into other artifacts (a library bundled in a jar, an NPM package of the HAL
console). For such a finding the manifest side shows the version of the stream of the same artifact, for example
`2.4.3.Final` in the SBOM against `2.4.4.Final` in the manifest, which is what the release provides for that library, and
the `SHADED IN` column tells that the SBOM copy is bundled in another artifact, so it only changes if that artifact is
rebuilt. When the manifest has no stream for the artifact, the version is `not in manifest`, and a note under the table
explains it. The `SHADED IN` column tells where the copy is.

When the SBOM has an application (a deployment of a bootable JAR, see [Server and application](../README.md)), the
`OWNER` column tells who ships the component, `server` or `application`, the application rows come first, and the two
copies of a component, the one of the server and the one of the application, are two entries. The streams of a manifest
are the ones of the server: the dependencies of an application are not managed by them. A vulnerability of an application
dependency is therefore never `fixed` nor `introduced` by a manifest, even if the manifest has no stream for it, it is
`unresolved` and the version of the manifest side is `not managed`. A note under the table says that it is fixed by
upgrading the dependency in the application. Two SBOMs are compared with their owners: a dependency that an application
upgraded is `fixed`.

A library present several times in the SBOM, at the top level and shaded into other artifacts, is one entry per
vulnerability, not one per copy: `BASELINE` or `TARGET` list the versions of the copies if they differ, and `SHADED IN`
lists the artifacts that contain it, `top-level` being one of them when the library is also a component of its own, for
example `top-level, jboss-client`.

The rows are ordered by status (`fixed`, `introduced`, then `unresolved`), then by component, and the vulnerabilities of a
component from the most severe to the least severe (`critical`, `high`, `medium`, `low`, then those without severity),
the CVE identifier breaking ties. A component affected by several vulnerabilities is repeated on each row, as
`osv-scanner` does.

The command also prints the Jakarta EE platform of each side, for example `baseline Jakarta EE 10 (...), target
Jakarta EE 11 (...)`, so a diff between the manifests of two platforms states what it compares. See
[Jakarta EE platform detection](jakartaee-platform.md).

---

## 5. Understanding Diff Statuses

The diff categorizes every detected vulnerability into one of three statuses:

| Status | Meaning | When it occurs |
|---|---|---|
| `fixed` | Vulnerability eliminated in the target | Present in the baseline version, but resolved in the target (e.g. library upgraded to a secure version). |
| `introduced` | Vulnerability newly added in the target | Absent in the baseline, but present in the target (e.g. new dependency added or library downgraded). |
| `unresolved` | Vulnerability remains across versions | Present in both the baseline and target (the flaw remains unpatched in the target release). |

---

## 6. Example Output

Running a diff produces a clear, tabular comparison followed by a summary breakdown:

```
STATUS      COMPONENT                                BASELINE     TARGET           SHADED IN     CVE              SEVERITY  FIXED IN
----------  ---------------------------------------  -----------  ---------------  ------------  ---------------  --------  --------
fixed       com.fasterxml.jackson.core:jackson-...   2.15.2       2.17.0           -             CVE-2023-35116   high      2.17.0
fixed       com.fasterxml.jackson.core:jackson-...   2.15.2       2.17.0           -             CVE-2023-12345   medium    2.16.0
fixed       moment                                   2.30.1       not in manifest  hal-console   CVE-2026-17495   medium    2.31.0
introduced  at.yawk.lz4:lz4-java                     1.11.4       1.10.2           -             CVE-2026-106449  low       1.11.4
unresolved  io.undertow:undertow-core                2.4.3.Final  2.4.4.Final      top-level, ...  CVE-2026-3260  medium    -

'not in manifest': the manifests have no stream for this artifact.
Diff summary: 3 fixed (1 High, 2 Medium), 1 introduced (1 Low), 1 unresolved (1 Medium).
```

The `SHADED IN` column is only displayed when a finding is on a shaded copy, the `OWNER` column when a side has an
application, as in the findings table of a scan.

### Reading the Columns

* **STATUS:** `fixed` (green), `introduced` (bold red), or `unresolved` (yellow).
* **COMPONENT:** Maven artifact coordinate (`groupId:artifactId`).
* **BASELINE:** The version of the component in the `--baseline` manifest, SBOM, installation or bootable JAR.
* **TARGET:** The version of the component in the `--target` manifest, SBOM, installation or bootable JAR.
* **SHADED IN:** The components the copy is bundled in, `top-level` if it is also a component of its own. The name keeps
  its end when it is too long for `--width`.
* **OWNER:** Who ships the component and so who fixes it: `server` (update the server), `application` (upgrade the
  dependency in the application) or `-` if the SBOM does not tell. Only displayed when a side has an application.
* **CVE:** The vulnerability identifier.
* **SEVERITY:** The highest CVSS severity rating (`critical`, `high`, `medium`, `low`).
* **FIXED IN:** The minimum upstream version that resolves the CVE (if known).
