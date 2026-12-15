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

One line, on the error output with the other progress lines (`Scanned ...`), for an SBOM, an installation, a bootable
JAR and `--manifest`:

```
Jakarta EE platform: Jakarta EE 11 (9 of 9 specification APIs found)
```

`diff` shows the platform of both sides, which is how an EE 10 to EE 11 comparison states what it compares:

```
Jakarta EE platform: baseline Jakarta EE 10 (9 of 9 specification APIs found), target Jakarta EE 11 (9 of 9 specification APIs found)
```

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

## 6. Limits

- The platform is the one of the **specification APIs**. It says nothing about which vulnerabilities apply: the
  findings are not filtered by platform, in particular no CVE is removed for the Security Manager. On the two servers of
  41.0.1.Final both scans have the same 21 vulnerabilities, and none of their descriptions mentions the Security Manager.
- The rules need an update for each new Jakarta EE platform.
- The platform is not recorded in the enriched SBOM, it is only displayed.
- A library scan with no Jakarta specification API is `unknown`.
