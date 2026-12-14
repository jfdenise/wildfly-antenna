/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.cyclonedx;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import dev.cyberstamp.maven.assembly.sbom.BomWriter;
import dev.cyberstamp.maven.assembly.sbom.SchemaVersions;
import org.cyclonedx.Version;
import org.cyclonedx.exception.GeneratorException;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Metadata;
import org.cyclonedx.model.metadata.ToolInformation;
import org.wildfly.cve.scanner.engine.ScanResult;
import org.wildfly.cve.scanner.model.SbomComponent;

/**
 * Records the result of a scan in a CycloneDX document.
 */
public final class SbomEnricher {

    /**
     * The name under which the scanner is recorded in the tools of the document.
     */
    public static final String TOOL_NAME = "wildfly-antenna";

    private static final String TOOL_DESCRIPTION = "WildFly SBOM CVE Scanner (Red Hat CSAF VEX + OSV.dev)";

    private SbomEnricher() {
    }

    /**
     * Sets the vulnerabilities of the document to the ones found by a scan, and records the scanner as a tool used to
     * produce it.
     *
     * @param bom the scanned document, modified
     * @param result the result of the scan
     */
    public static void enrich(final Bom bom, final ScanResult result) {
        final List<org.cyclonedx.model.vulnerability.Vulnerability> vulnerabilities = new ArrayList<>();
        result.vulnerabilities().forEach(v -> vulnerabilities.add(VulnerabilityMapper.toCycloneDx(v)));
        bom.setVulnerabilities(vulnerabilities);
        addJvm(bom, result.jvm());
        addTool(bom);
    }

    /**
     * Records the scanned JVM as a platform component, so that the vulnerabilities affecting it refer to a component
     * of the document. Only when a vulnerability affects it, and once.
     */
    private static void addJvm(final Bom bom, final SbomComponent jvm) {
        if (jvm == null || bom.getVulnerabilities().stream().noneMatch(
                v -> v.getAffects() != null && v.getAffects().stream().anyMatch(a -> jvm.bomRef().equals(a.getRef())))) {
            return;
        }
        if (bom.getComponents() != null && bom.getComponents().stream().anyMatch(c -> jvm.bomRef().equals(c.getBomRef()))) {
            return;
        }
        final Component component = new Component();
        component.setType(Component.Type.PLATFORM);
        component.setBomRef(jvm.bomRef());
        component.setGroup(jvm.group());
        component.setName(jvm.name() + " (OpenJDK)");
        component.setVersion(jvm.version());
        component.setPurl(jvm.purl());
        component.setDescription("The JVM the server runs on, scanned for OpenJDK vulnerabilities");
        bom.addComponent(component);
    }

    /**
     * Enriches the document and writes it as JSON, using the schema version of the document when it is supported.
     *
     * @param bom the scanned document, modified
     * @param result the result of the scan
     * @param output the file to write
     * @throws IOException if the file cannot be written
     * @throws GeneratorException if the document cannot be serialized
     */
    public static void write(final Bom bom, final ScanResult result, final Path output)
            throws IOException, GeneratorException {
        enrich(bom, result);
        final Path parent = output.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        BomWriter.writeJson(bom, output, true, schemaVersion(bom));
    }

    private static Version schemaVersion(final Bom bom) {
        final String declared = bom.getSpecVersion();
        try {
            // Vulnerabilities need CycloneDX 1.4 or later
            final Version version = SchemaVersions.resolve(declared);
            return version.getVersion() < Version.VERSION_14.getVersion() ? SchemaVersions.latest() : version;
        } catch (IllegalArgumentException e) {
            return SchemaVersions.latest();
        }
    }

    private static void addTool(final Bom bom) {
        if (bom.getMetadata() == null) {
            bom.setMetadata(new Metadata());
        }
        final Metadata metadata = bom.getMetadata();
        if (metadata.getToolChoice() == null) {
            metadata.setToolChoice(new ToolInformation());
        }
        final List<Component> tools = metadata.getToolChoice().getComponents();
        if (tools.stream().noneMatch(t -> TOOL_NAME.equals(t.getName()))) {
            final Component tool = new Component();
            tool.setType(Component.Type.APPLICATION);
            tool.setName(TOOL_NAME);
            tool.setVersion(version());
            tool.setDescription(TOOL_DESCRIPTION);
            tools.add(tool);
        }
    }

    private static String version() {
        final String version = SbomEnricher.class.getPackage().getImplementationVersion();
        return version == null ? "1.0.0" : version;
    }
}
