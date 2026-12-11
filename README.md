# wildfly-cve-scanner

Scans the CycloneDX SBOM of a WildFly or JBoss EAP distribution and writes it enriched with the known vulnerabilities of
its components. The input can be an SBOM, a compressed SBOM, an installation directory or a bootable JAR.

Upstream components are matched on exact package and version through OSV.dev. Red Hat built components (JBoss EAP) are
settled with Red Hat CSAF VEX data. The WildFly triage suppressions are applied to WildFly only. CISA KEV and FIRST EPSS
can optionally add exploit data (`--kev`, `--epss`), and an optional NVD fallback covers what OSV does not know.

```bash
mvn -q install
java -jar cli/target/wildfly-cve-scanner-cli-1.0.0.Final-SNAPSHOT.jar bootable-server.jar
```

- [Command line](docs/cli.md)
- [Specification](docs/specification.md): sources and strategy, upstream and downstream
- [Architecture](docs/architecture.md)
