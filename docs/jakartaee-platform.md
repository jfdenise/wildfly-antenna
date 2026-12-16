# Jakarta EE platform detection

This document specifies how `wildfly-antenna` finds the **Jakarta EE platform** (for example Jakarta EE 10 or 11) a
scanned server or manifest is built on, and how it is displayed.

## 1. Why

WildFly ships one distribution per Jakarta EE platform, with its own manifest (`org.wildfly.channels:wildfly-ee-10`,
`org.wildfly.channels:wildfly-ee`) and its own installation. Which vulnerabilities apply can depend on the platform: a
component replaced in a newer platform leaves no finding, and the Security Manager is not supported by the EE 11 distribution (standard WildFly 40 and later refuses to start with it, see the WildFly documentation, *Different Flavors of WildFly*). A scan
result is only meaningful when you know which platform it was made on, so the scan states it.

The platform is **detected, not declared**. An SBOM carries no property for it, and the name of a manifest says only
which manifest was requested, not what it contains. What a server contains is the version of its Jakarta specification
APIs, so the detection reads those.

## 2. Display

On the error output with the other progress lines (`Scanned ...`), for an SBOM, an installation, a bootable JAR and
`--manifest`: the platform and, for an SBOM, an installation and a bootable JAR, the JVM of the scan, which is the other
condition of the rules (see section 6):

```
Jakarta EE platform: Jakarta EE 11 (9 of 9 specification APIs found)
JVM: temurin:25.0.1 (--jvm)
```

`diff` shows the platform of both sides, which is how an EE 10 to EE 11 comparison states what it compares:

```
Jakarta EE platform: baseline Jakarta EE 10 (9 of 9 specification APIs found), target Jakarta EE 11 (9 of 9 specification APIs found)
```

The JVM line says where the JVM comes from: `(--jvm)`, or `(the JVM running the scanner)`, the default, which may not be
the JVM of the server. It is `none` with `--no-jvm`, or when the running JVM is not supported (Semeru, OpenJ9, GraalVM,
a Red Hat build: use `--jvm`). `--manifest` and `diff` have no JVM unless `--jvm` is given, and only then print the JVM
line. A rule with a Java condition is never applied without a JVM.

| Message | Meaning |
|---|---|
| `Jakarta EE 11 (n of m specification APIs found)` | One platform matches, none of its APIs contradicts it. `n` rules matched out of the `m` of the platform. |
| `unknown, no Jakarta EE specification API found` | None of the APIs of any platform is present, for example a library scan. |
| `ambiguous, the specification APIs found belong to several platforms` | The APIs found point to different platforms, or one of them contradicts the platform the others match. Nothing is guessed. |

## 3. Detection

The components used are the ones of the scan: the components of the SBOM, or the streams of the manifests. A component
**shaded in another one** is ignored, as it is not part of the platform of the server.

For each platform, each rule names an artifact and a range of versions. An artifact has one of three outcomes:

| Outcome | When |
|---|---|
| match | The artifact is present, and one of its versions is in the range. |
| mismatch | The artifact is present, and none of its versions is in the range. |
| nothing | The artifact is absent. |

**A server can be trimmed**, so an absent artifact says nothing about the platform: it is neither a match nor a
mismatch. A server reduced to the Servlet API is still recognized.

A platform is **detected** when at least `min-matches` of its rules match and none is a mismatch. The platform is
reported when exactly one is detected. If none matches, the result is `unknown`. In any other case it is `ambiguous`:
two platforms detected, or a platform matched by some artifacts and contradicted by others.

Only the **major and minor** numbers of a specification matter, so the patch release of an API (`6.0.1`) stays in the
range. The reason for a range on the specification API and not on a feature pack: the APIs are what is in the
classpath of the server, whatever the way it was provisioned.

## 4. The rules file

The rules are in a properties file bundled with the scanner,
[`core/src/main/resources/jakartaee-platforms.properties`](../core/src/main/resources/jakartaee-platforms.properties).

```properties
min-matches=1

platform.10.name=Jakarta EE 10
platform.10.rule.servlet=jakarta.servlet:jakarta.servlet-api [6.0,6.1)
platform.10.rule.persistence=jakarta.persistence:jakarta.persistence-api [3.1,3.2)

platform.11.name=Jakarta EE 11
platform.11.rule.servlet=jakarta.servlet:jakarta.servlet-api [6.1,6.2)
platform.11.rule.persistence=jakarta.persistence:jakarta.persistence-api [3.2,3.3)
```

| Key | Value |
|---|---|
| `min-matches` | How many rules of a platform must match, a positive number. It is `1` so that a trimmed server is detected. |
| `platform.<id>.name` | The name displayed. The id is compared as a version, the most recent platform is the highest id. |
| `platform.<id>.rule.<label>` | `groupId:artifactId range`. The range is a Maven interval: `[6.0,6.1)` is 6.0 included up to 6.1 excluded, `[6.0,)` has no upper bound, `[6.0]` is exactly 6.0. |

An invalid file (a range that is not an interval, a platform without name or rule, a missing `min-matches`) is an error
when it is read.

Bundled rules are the only source today: there is no option to give another file.

### 4.1 The rules of EE 10 and EE 11

The rules use the specification APIs whose version changed between the two platforms. They are the versions of the
platform BOMs `jakarta.platform:jakarta.jakartaee-bom` 10.0.0 and 11.0.0 on Maven Central.

| API | EE 10 | EE 11 |
|---|---|---|
| `jakarta.servlet:jakarta.servlet-api` | 6.0 | 6.1 |
| `jakarta.persistence:jakarta.persistence-api` | 3.1 | 3.2 |
| `jakarta.enterprise:jakarta.enterprise.cdi-api` | 4.0 | 4.1 |
| `jakarta.ws.rs:jakarta.ws.rs-api` | 3.1 | 4.0 |
| `jakarta.annotation:jakarta.annotation-api` | 2.1 | 3.0 |
| `jakarta.security.enterprise:jakarta.security.enterprise-api` | 3.0 | 4.0 |
| `jakarta.websocket:jakarta.websocket-api` | 2.1 | 2.2 |
| `jakarta.interceptor:jakarta.interceptor-api` | 2.1 | 2.2 |
| `jakarta.authorization:jakarta.authorization-api` | 2.1 | 3.0 |

Why not compare against every component of the platform BOM: a server often ships a patch release the BOM does not
list. For EE 10, `jakarta.mail-api` 2.1.3, `jakarta.json-api` 2.1.3 and `jakarta.servlet.jsp.jstl-api` 3.0.2 are the
versions of the EE 11 BOM, and the EE 10 BOM has 2.1.0, 2.1.0 and 3.0.0. Counting such components would give a
false EE 11 signal on an EE 10 server. The rules only use APIs whose major or minor number changes.

### 4.2 Adding a platform

Add a `platform.<id>.name` and its rules, from the versions of the BOM of that platform. Check the result with a real
server of each platform, and check that the other platform's server does not match it. The most recent id is the most
recent platform. Jakarta EE 12 is not published at the time of writing, so it has no rule.

## 5. Checked on

The `wildfly-ee-10` manifest was published up to 41.0.1.Final, while `wildfly-ee` has a 42.0.1.Final, so the two were
compared at 41.0.1.Final. Results of 2026-12-15:

| Input | Result |
|---|---|
| SBOM of a server provisioned with `wildfly-ee-10` 41.0.1.Final | Jakarta EE 10 (9 of 9) |
| SBOM of a server provisioned with `wildfly-ee` 41.0.1.Final | Jakarta EE 11 (9 of 9) |
| `diff` of the two manifests | baseline EE 10, target EE 11 |
| `--manifest org.wildfly.channels:wildfly:41.0.1.Final` | Jakarta EE 11 (9 of 9) |

A first EE 10 provisioning, which was found to hold EE 11 jars (`jakarta.servlet-api-6.1.0.jar`) despite its EE 10
feature pack, was not detected by its name or feature pack but by its APIs. This is the reason the detection reads
the APIs and not the feature pack.

## 6. Findings that do not apply to a platform or a JVM

A vulnerability can apply to one platform and not to another, even on a component the two share, and to one JVM and
not to another. The first such case is the **Security Manager**: Jakarta EE 11 does not support it (standard WildFly
40 and later refuses to start with it and no longer ships its subsystem), EE 10 still can, and Java 24 and later
disable it for good (JEP 486), whatever the platform. A vulnerability that can only be exploited through the Security
Manager does not apply to an EE 11 server, nor to a server running on Java 24 or later.

Such a finding is **never removed**. It stays in the report, with a status stating that it does not apply and why, so
that the reader can see the rule and disagree with it:

- when the finding has no analysis yet, the CycloneDX analysis is `not_affected`, with the justification
  `requires_environment`, and the detail names the platform and the rule, for example `Does not apply on Jakarta EE 11,
  rule security-manager: requires the Java Security Manager, which Jakarta EE 11 does not support`. When it already has
  one, see the paragraph below. In both cases the property `wildfly-antenna:not-applicable` of the vulnerability holds
  the reason;
- the table shows `not_affected` in the `ANALYSIS` column, which is displayed as soon as a finding has an analysis, and
  ends with a line naming the rule and the vulnerabilities:
  `CVE-A, CVE-B: not applicable, on Jakarta EE 11, rule security-manager: ...`, one line by reason. `diff` ends with the
  same line.

Each condition is enough on its own, and the reason says each one that holds, for example `on Jakarta EE 11, rule
security-manager: ... and on Java 25 (temurin:25.0.1), rule security-manager: ...`. The platform condition only holds
when the platform is **detected**, never when it is unknown or ambiguous. The Java condition only holds when the JVM
is known: it is the JVM of the scan, the one given with `--jvm` or, by default, the one running the scanner (none for
`--manifest`, and none with `--no-jvm`, which never applies it). A vulnerability that
already has an analysis (Red Hat VEX, triage) **says both**: it keeps the state and the justification of that analysis,
which is more specific than a rule, and the statement of the rule is appended to its detail, for example
`<VEX detail> | Does not apply on Jakarta EE 11, rule security-manager: ...`. The `ANALYSIS` column says both too, the
state followed by the rule, for example `in_triage,not_applicable(security-manager)`, and the table also lists it on a
`not applicable` line. The rules are
applied by `scan` after the findings are correlated, so they apply to an SBOM, an installation, a bootable JAR,
`--manifest` and `diff` alike.

### 6.1 The rules file

[`core/src/main/resources/jakartaee-rules.properties`](../core/src/main/resources/jakartaee-rules.properties), bundled
with the scanner:

```properties
rule.security-manager.platforms=11
rule.security-manager.reason=requires the Java Security Manager, which Jakarta EE 11 does not support
rule.security-manager.min-java=24
rule.security-manager.java-reason=requires the Java Security Manager, which Java 24 and later permanently disable (JEP 486)
rule.security-manager.ids=CVE-2026-15560, CVE-2026-147584
```

| Key | Value |
|---|---|
| `rule.<id>.ids` | The curated vulnerabilities, comma separated, matched by id. Required. |
| `rule.<id>.platforms` | Optional. The platform ids the vulnerabilities do not apply to, comma separated. |
| `rule.<id>.reason` | Why, shown in the analysis. Required with `platforms`. |
| `rule.<id>.min-java` | Optional. The first Java feature release the vulnerabilities do not apply to, for example `24`. |
| `rule.<id>.java-reason` | Why, shown in the analysis. Required with `min-java`. |

A rule needs `platforms`, `min-java` or both. The vulnerabilities are **curated, not guessed from their text**: the
description of a vulnerability cannot tell one that **requires** the Security Manager from one that it **mitigates**
(CVE-2020-9484 says "the default unless a SecurityManager is used", the Security Manager is a mitigation there).
Only list a vulnerability that cannot be exploited without the environment. The curated ones are:

| Vulnerability | Why it needs the Security Manager |
|---|---|
| CVE-2026-15560 | openjdk-orb: "when EAP runs with -secmgr". |
| CVE-2026-147584 | `jboss-vfs`: `VirtualFilePermission.implies()` is only reached through `SecurityManager.checkPermission()`: the 9 places of `VirtualFile` that build a `VirtualFilePermission` are all guarded by `System.getSecurityManager() != null`. Red Hat: "exploitation relies on an active Java SecurityManager". |

`jboss-vfs` 3.3.2.Final is in both the EE 10 and the EE 11 servers of 41.0.1.Final. CVE-2026-147584 is not reported by
a scan today: OSV does not know it (404) and NVD has it as "Awaiting Analysis". The rule marks it whenever a scan
reports it.

On the two servers of 41.0.1.Final, both scans have the same 21 vulnerabilities, and none of them is curated, so the
rule marks nothing today. The rule is covered by unit tests.

## 7. Limits

- The platform is the one of the **specification APIs**.
- Only the Security Manager rule exists, and only its curated vulnerabilities are caught. A vulnerability that needs
  the Security Manager and is not listed is not marked.
- The Java condition is the feature release of the JVM of the scan (`--jvm`, by default the one running the scanner,
  which may not be the one the server runs on: it is not known from its SBOM or its installation). `diff` uses one JVM
  for both sides.
- The rules need an update for each new Jakarta EE platform.
- The platform is not recorded in the enriched SBOM, only the findings not applicable to it are.
- A library scan with no Jakarta specification API is `unknown`.
- Bundled rules are the only source: there is no option to give another file.
