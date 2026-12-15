# CPE Mapping Tool

The CPE mapping tool (`tools/cpe-mapping`) maintains and verifies the mapping between Maven artifact coordinates (`groupId:artifactId`)
and NVD CPE dictionary entries (`vendor:product`).

The mapping file is bundled in `core/src/main/resources/cpe-mappings.yaml` and is used by `wildfly-antenna --nvd-fallback`
when OSV.dev returns no findings for a component.

---

## 1. Building and Running

The tool is packaged as an executable shaded JAR:

```bash
mvn package -pl tools/cpe-mapping -DskipTests
```

Run the tool by passing an SBOM and pointing to the mapping file:

```bash
java -jar tools/cpe-mapping/target/wildfly-antenna-cpe-mapping.jar SBOM.cdx.json \
    --mapping core/src/main/resources/cpe-mappings.yaml [--update] [--all] [--no-search]
```

### Options

| Option | Description |
|---|---|
| `--mapping FILE` | Path or URL to the `cpe-mappings.yaml` file (required). |
| `--update` | Automatically update deprecated CPEs and append new artifacts with candidate CPEs to the `toCheck` section. |
| `--all` | Check every mapped entry in the file against the NVD CPE dictionary, not just those present in the provided SBOM. |
| `--no-search` | Do not search the NVD dictionary for candidate products when encountering new artifacts (lists them only). |

> **Tip:** Export `NVD_API_KEY` in your environment before running to reduce the NVD query delay from 6.5 s to 0.7 s.

---

## 2. Structure of `cpe-mappings.yaml`

The mapping file contains three sections, each sorted by `groupId`, then `artifactId`. An artifact may only appear in one section:

1. **`mappings`**: Validated mappings used by the scanner.
   ```yaml
   mappings:
     "org.apache.commons:commons-compress": "apache:commons_compress"
     "io.grpc:grpc-api": "grpc:grpc:java"
   ```
2. **`notMapped`**: Artifacts reviewed and determined not to have an applicable NVD CPE, along with the rationale.
   ```yaml
   notMapped:
     "org.jboss.narayana:narayana-jta": "No NVD product exists for Narayana"
   ```
3. **`toCheck`**: Newly discovered artifacts that require triage, along with potential candidate CPEs found during dictionary search.
   ```yaml
   toCheck:
     "org.example:sample-lib":
       - "example:sample_lib"
   ```

The scanner ignores `notMapped` and `toCheck`.

---

## 3. How the Tool Works

- **Dictionary Verification:** For each `vendor:product` mapped to artifacts in the SBOM (or all mappings with `--all`),
  it queries NVD to verify the CPE is still active in the dictionary.
- **Deprecation Handling:** If NVD has deprecated a product in favor of another one, the tool reports it and updates the entry
  when `--update` is passed, preserving comments and formatting.
- **Removed Products:** If a product was removed from the dictionary or deprecated without replacement, the tool reports it
  without automatic changes so a maintainer can make a triage decision.
- **Multi-Version Checks:** A product mapped to artifacts across different version streams is flagged so independently versioned
  sub-modules are reviewed.
- **New Artifact Discovery:** Artifacts found in the SBOM that are absent from all three sections are classified as **new**.
  The tool searches the NVD CPE dictionary for matching product names and adds them to `toCheck` with candidate matches when `--update` is used.
- **Human Triage:** Maintainers review entries in `toCheck`, confirm whether the product name and version scheme match the Maven artifact,
  and move the entry to `mappings` (if valid) or `notMapped` (if no valid CPE exists).

---

## 4. Release Maintenance Workflow

For each new WildFly release:

1. Obtain the CycloneDX SBOM of the new release (e.g. provisioned server or manifest).
2. Run the tool with `--update`:
   ```bash
   java -jar tools/cpe-mapping/target/wildfly-antenna-cpe-mapping.jar sbom.cdx.json \
       --mapping core/src/main/resources/cpe-mappings.yaml --update
   ```
3. Review the `toCheck` section in `core/src/main/resources/cpe-mappings.yaml`.
4. Move verified entries to `mappings` and unmappable entries to `notMapped`.
5. Run the tool again without `--update` to confirm an exit status of `0`:
   ```bash
   java -jar tools/cpe-mapping/target/wildfly-antenna-cpe-mapping.jar sbom.cdx.json \
       --mapping core/src/main/resources/cpe-mappings.yaml
   ```
