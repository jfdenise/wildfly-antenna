# JBoss EAP and Red Hat built components

How `wildfly-antenna` scans JBoss EAP, and any component built by Red Hat: how such a component is recognised, how its
product CPE is found, and why Red Hat security data, not OSV.dev alone, settles its findings. The rest of the
documentation covers WildFly and the community libraries: [specification.md](specification.md) (what is reported, from
which source), [architecture.md](architecture.md) (how the code is organised), [cli.md](cli.md) (how to run it).

## 1. Why EAP is scanned differently

A component is either **upstream** or **downstream**, and the two are not scanned the same way:

- An **upstream** component is a community build (WildFly, community libraries). Its vulnerabilities come from public
  vulnerability databases, matched on the exact package and version.
- A **downstream** component is a Red Hat build (JBoss EAP, EAP XP). Red Hat backports fixes without changing the
  upstream version, so a database keyed on upstream versions reports vulnerabilities Red Hat has already fixed. For
  these components Red Hat's own security data is authoritative.

One SBOM can mix both, as EAP bundles Red Hat builds and upstream libraries. The decision is therefore taken **per
component**, with one exception: the suppressions, decided per SBOM (section 6).

| | Upstream | Downstream |
|---|---|---|
| Typical SBOM | WildFly, community libraries | JBoss EAP, Red Hat built libraries |
| Primary source | OSV.dev | OSV.dev, then Red Hat as authority |
| Secondary source | NVD by CPE (opt-in fallback) | Red Hat Hydra and CSAF VEX |
| Who decides whether a CVE applies | OSV, on package and version ranges | Red Hat, through its VEX assessment |
| Suppressions | WildFly rules, if the whole SBOM is upstream | Never |
| Fixed version | From OSV fixed events | From the VEX fix for components Red Hat tracks, else OSV |
| Analysis in output | None | VEX state mapped to a CycloneDX analysis |
| Confidence | High from OSV, lower from NVD | High |

A scan of a channel manifest (`--manifest`) is always upstream: a manifest declares no product CPE and no Red Hat
qualifier is matched, so none of this applies.

## 2. Classification

A component is **downstream** when any of these holds:

- it carries its own CPE starting with `cpe:/a:redhat:`;
- its version or purl contains a Red Hat qualifier, matching `[.-]redhat-\d+` (for example `1.2.3.redhat-00004`).

Every other component is **upstream**. The classification is `ProductCpes.resolve(component)`: it returns a Red Hat CPE
for a downstream component and nothing for an upstream one.

Applying the product CPE to every component produces false positives: injecting an EAP CPE into a WildFly SBOM raised
7 findings to 540. This is why the classification is per component.

## 3. The product CPE

A downstream component is attributed a **product CPE**, taken from the SBOM: the CPE of the root component, and the CPEs
of the components of type `framework`. When the product has several layers, the `microprofile` layer is chosen if the
component location contains the layer prefix and the product name contains `xp` or `microprofile`.

The product CPE tells Red Hat which product stream the component belongs to, for example
`cpe:/a:redhat:jboss_enterprise_application_platform:8.1`. It selects the VEX entries that apply (section 4.2, step 3).

The option `--cpe` overrides it:

```bash
wildfly-antenna sbom.cdx.json --cpe cpe:/a:redhat:jboss_enterprise_application_platform:8.1
```

Upstream components never receive the product CPE and are not looked up in Red Hat data.

The Maven artifact to CPE mapping of the NVD fallback (`--cpe-mappings`) is a different thing, and applies to upstream
components only: see [the specification](specification.md#33-the-cpe-mapping).

## 4. Sources and strategy

### 4.1 Sources of information

1. **OSV.dev**, as for upstream, so that Red Hat built components are not missed.
2. **Red Hat Security Data API (Hydra)**. `cve.json?package=<artifact>` lists the CVEs Red Hat tracks for a package
   name.
3. **Red Hat CSAF VEX**. `https://security.access.redhat.com/data/csaf/v2/vex-feed/<year>/<cve>.json`, one document per
   CVE, with the state of the CVE per product.

### 4.2 Strategy

OSV compares a version against upstream ranges. For a Red Hat build that is unreliable: Red Hat backports a fix into the
version it ships, so OSV can report a CVE that is already fixed. Red Hat is the authority for its own builds, and the
strategy is to **let Red Hat settle or add to what OSV found**. The Red Hat lookup is skipped entirely when the SBOM has
no downstream component.

```mermaid
flowchart TD
    A[Downstream component] --> B[OSV findings]
    A --> C[Red Hat package search<br/>by artifact name]
    C --> D[CSAF VEX per CVE]
    D --> E{VEX entry for this<br/>product and component?}
    E -->|no| F[Ignore]
    E -->|yes| G[State, advisory, fix]
    B --> H{Every VEX entry says<br/>fixed or not affected?}
    G --> H
    H -->|yes| I[OSV finding dropped,<br/>VEX recorded as resolved / not_affected]
    H -->|no| J[Finding kept, VEX analysis attached]
    G --> K[CVE Red Hat tracks that OSV missed:<br/>added with its advisories]
```

1. **OSV** findings are collected as for upstream ([specification](specification.md#32-strategy), step 1).
2. **Red Hat package search.** For every distinct artifact name among the downstream components, the CVEs Red Hat lists
   for the package are collected.
3. **VEX.** For every such CVE, the VEX document is fetched. Its entries are filtered:
   - the document must target the component: the component name is compared with the packages of the document,
     case-insensitively, with `-` and `_` treated alike, and ignoring the prefixes `eap8-`, `eap7-`, `eap-` and `jboss-`;
   - the entries of the **product** (the CPE of section 3) that name the component are selected. An entry belongs to
     the product if it is about the same stream (`...:8.1`, with or without a platform suffix such as `::el9`) or about
     the bare major version (`...:8`, used by some older documents). The entries of another stream (`...:8.0`,
     `...:8.10`, `...:7.4`) do not apply to an `...:8.1` product. A document that does not list the stream of the
     product is ignored.
4. **Settling.** An OSV finding on a downstream component is **dropped** when the VEX entries say only *fixed* or
   *not affected* (the finding is "settled"). If the VEX says anything else, or says nothing about the component, the
   OSV finding is kept.
5. **Adding.** A CVE that Red Hat tracks for a component, and that OSV did not report, is added, with the Red Hat
   advisories (RHSA).

### 4.3 VEX states and the analysis

| VEX state | CycloneDX analysis |
|---|---|
| fixed | state `resolved` |
| not affected | state `not_affected`, justification `code_not_reachable` |
| fix deferred, will not fix | state `in_triage`, justification `requires_configuration` |
| under investigation, out of support scope, affected, other | state `in_triage` |

When one CVE has several components with different states, the analysis of the vulnerability keeps the most relevant
one: `in_triage` over `resolved` over `not_affected`. A CVE is therefore never reported as resolved while a component
is still in triage.

**Fixed in.** The oldest fixed version newer than the component version. If every fix is older than the component, the
latest fix (the component already contains a backport).

## 5. What is reported

- **Ratings.** When Red Hat tracks the CVE for a downstream component, its ratings are placed first.
- **Analysis.** The enriched SBOM carries the VEX state as the `analysis` of the vulnerability (section 4.3).
- **Findings table.** The `ANALYSIS` column appears when the SBOM has Red Hat built components. It is the Red Hat
  assessment: `resolved`, `not_affected` or `in_triage`. On a terminal it is green when `resolved` or `not_affected` and
  yellow when `in_triage`.
- **Advisories.** The Red Hat advisories (RHSA) of the CVE are listed in the `advisories` of the vulnerability.

Scan a JBoss EAP SBOM. No suppression is applied, and Red Hat data settles the findings of the Red Hat built
components:

```bash
wildfly-antenna eap-sbom.cdx.json
```

## 6. Suppressions

None. The WildFly triage rules describe WildFly. If **any** component of an SBOM is a Red Hat build, the SBOM is treated
as JBoss EAP, and no suppression is applied, or even fetched. Applying a WildFly triage decision to EAP would hide
vulnerabilities that EAP may still have.

## 7. Operating notes

- **Red Hat throttles the client.** Red Hat answers HTTP 403, not only 429, when it receives too many requests. The
  request is retried up to 5 times, honouring `Retry-After` or backing off (1 s, 2 s, 4 s, 8 s). The lookups still
  refused are reported by one warning telling that the results are incomplete, and the answers already obtained are
  cached, so running the scan again completes them. Use fewer `--workers` to avoid it.
- **Cache.** The Red Hat package answers (`rh_pkg`) are kept `--cache-max-age` (24 hours), the VEX documents
  (`csaf_vex`) 7 times longer. An expired copy is used, with a warning, when Red Hat cannot be reached. See the
  [cache](cli.md#cache).
- **Suppressions are not applied to my EAP scan.** This is intended: at least one component is a Red Hat build, so the
  SBOM is treated as EAP.

## 8. Reference result

| SBOM | Components | Result |
|---|---|---|
| JBoss EAP 8.1.9.1 | 1007 | 274 CVEs on 221 components, identical to the Python scanner |
