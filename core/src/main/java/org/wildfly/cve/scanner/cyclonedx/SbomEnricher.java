/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.cyclonedx;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.stream.Collectors;

import dev.cyberstamp.maven.assembly.sbom.BomWriter;
import dev.cyberstamp.maven.assembly.sbom.SchemaVersions;
import org.cyclonedx.Version;
import org.cyclonedx.exception.GeneratorException;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Metadata;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.metadata.ToolInformation;
import org.wildfly.cve.scanner.engine.ScanResult;
import org.wildfly.cve.scanner.model.AffectedComponent;
import org.wildfly.cve.scanner.model.Owner;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;

/**
 * Records the result of a scan in a CycloneDX document.
 */
public final class SbomEnricher {

    /**
     * The name under which the scanner is recorded in the tools of the document.
     */
    public static final String TOOL_NAME = "wildfly-antenna";

    /** The component property naming who ships a vulnerable component: the server framework or the deployment. */
    public static final String OWNER_PROPERTY = "wildfly-antenna:owner";

    /** The component property giving the kind of owner of a vulnerable component: server, application or runtime. */
    public static final String OWNER_TYPE_PROPERTY = "wildfly-antenna:owner-type";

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
        final Map<String, SbomComponent> affected = result.affectedComponents().stream()
                .collect(Collectors.toMap(SbomComponent::bomRef, Function.identity(), (a, b) -> a));
        final boolean owned = result.hasApplication();
        for (VulnerabilityRecord record : result.vulnerabilities()) {
            final org.cyclonedx.model.vulnerability.Vulnerability vulnerability = VulnerabilityMapper.toCycloneDx(record);
            if (owned) {
                vulnerability.setRecommendation(recommendation(record, affected));
            }
            vulnerabilities.add(vulnerability);
        }
        bom.setVulnerabilities(vulnerabilities);
        if (owned) {
            addOwners(bom, affected.keySet(), result.allComponents());
        }
        addJvm(bom, result.jvm());
        addTool(bom);
    }

    /**
     * What each owner has to do, one sentence by owner: the components of the server are fixed by updating it, the ones
     * of an application by upgrading them, to the fixed version when it is known.
     */
    private static String recommendation(final VulnerabilityRecord record, final Map<String, SbomComponent> components) {
        final Map<Owner, List<String>> byOwner = new TreeMap<>(Comparator
                .<Owner, String> comparing(o -> o.type().name()).thenComparing(Owner::name));
        for (AffectedComponent affected : record.affected()) {
            final SbomComponent component = components.get(affected.bomRef());
            final Owner owner = component == null ? Owner.UNKNOWN : component.owner();
            final String upgrade = component == null ? affected.bomRef() : component.displayName();
            final String target = affected.fixedVersion() == null ? "" : " to " + affected.fixedVersion();
            final List<String> actions = byOwner.computeIfAbsent(owner, k -> new ArrayList<>());
            final String action = upgrade + " " + (affected.version().isEmpty() ? "" : affected.version()) + target;
            if (!actions.contains(action.trim())) {
                actions.add(action.trim());
            }
        }
        final List<String> sentences = new ArrayList<>();
        for (Map.Entry<Owner, List<String>> entry : byOwner.entrySet()) {
            final Owner owner = entry.getKey();
            switch (owner.type()) {
                case SERVER:
                    sentences.add(owner.label() + ": update the server.");
                    break;
                case APPLICATION:
                    sentences.add(owner.label() + ": upgrade " + String.join(", ", entry.getValue())
                            + ", then rebuild the application.");
                    break;
                case RUNTIME:
                    sentences.add("JVM: update the JDK the server runs on.");
                    break;
                default:
                    break;
            }
        }
        return sentences.isEmpty() ? null : String.join(" ", sentences);
    }

    /**
     * Records who ships each vulnerable component, so that the document alone tells who has to act. The components of
     * the document are visited in the order {@code allComponents} was flattened in.
     */
    private static void addOwners(final Bom bom, final Set<String> affected, final List<SbomComponent> flattened) {
        final Iterator<SbomComponent> next = flattened.iterator();
        visit(bom.getComponents(), next, affected);
    }

    private static void visit(final List<Component> components, final Iterator<SbomComponent> next,
            final Set<String> affected) {
        if (components == null) {
            return;
        }
        for (Component component : components) {
            if (!next.hasNext()) {
                return;
            }
            final SbomComponent flat = next.next();
            if (affected.contains(flat.bomRef()) && flat.owner().known()) {
                addProperty(component, OWNER_TYPE_PROPERTY, flat.owner().type().name().toLowerCase(Locale.ROOT));
                if (!flat.owner().name().isEmpty()) {
                    addProperty(component, OWNER_PROPERTY, flat.owner().name());
                }
            }
            visit(component.getComponents(), next, affected);
        }
    }

    private static void addProperty(final Component component, final String name, final String value) {
        final Property property = new Property();
        property.setName(name);
        property.setValue(value);
        if (component.getProperties() == null) {
            component.setProperties(new ArrayList<>());
        }
        component.getProperties().removeIf(p -> name.equals(p.getName()));
        component.getProperties().add(property);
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
