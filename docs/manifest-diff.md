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

To compare two channel manifests, run the `diff` subcommand with `--baseline` and `--target`:

```bash
wildfly-antenna diff --baseline org.wildfly.channels:wildfly:39.0.0.Final --target org.wildfly.channels:wildfly:42.0.1.Final
```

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
STATUS       COMPONENT                               BASELINE  TARGET   CVE             SEVERITY  FIXED IN
----------------------------------------------------------------------------------------------------------
fixed        com.fasterxml.jackson.core:jackson-...  2.15.2    2.17.0   CVE-2023-35116  high      2.17.0
introduced   at.yawk.lz4:lz4-java                    1.11.4    1.10.2   CVE-2026-106449 low       1.11.4
unresolved   org.apache.commons:commons-compress     1.26.0    1.26.0   CVE-2024-26308  medium    1.26.1

Diff summary: 1 fixed (1 High), 1 introduced (1 Low), 1 unresolved (1 Medium).
```

### Reading the Columns

* **STATUS:** `fixed` (green), `introduced` (bold red), or `unresolved` (yellow).
* **COMPONENT:** Maven artifact coordinate (`groupId:artifactId`).
* **BASELINE:** The version of the component in the `--baseline` manifest.
* **TARGET:** The version of the component in the `--target` manifest.
* **CVE:** The vulnerability identifier.
* **SEVERITY:** The highest CVSS severity rating (`critical`, `high`, `medium`, `low`).
* **FIXED IN:** The minimum upstream version that resolves the CVE (if known).
