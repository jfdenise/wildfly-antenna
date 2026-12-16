/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.sbom;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import dev.cyberstamp.maven.assembly.sbom.BomReader;
import dev.cyberstamp.maven.assembly.sbom.Purl;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.BomReference;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.wildfly.cve.scanner.model.Ecosystem;
import org.wildfly.cve.scanner.model.Owner;
import org.wildfly.cve.scanner.model.ProductCpe;
import org.wildfly.cve.scanner.model.SbomComponent;

/**
 * Reads a CycloneDX SBOM into the model used by the scanner.
 */
public final class SbomReader {

    private SbomReader() {
    }

    /**
     * @param input a CycloneDX JSON file, gzip compressed or not, a directory containing one, or a bootable JAR
     *        containing one in {@value SbomLocator#JAR_SBOM_DIRECTORY}, see {@link SbomLocator#locate(Path)}
     * @return the SBOM
     * @throws IllegalArgumentException if there is no SBOM, or it is not a readable CycloneDX document
     */
    public static ScannedSbom read(final Path input) {
        final Path file = SbomLocator.locate(input);
        final Bom bom;
        if (SbomLocator.isArchive(file)) {
            bom = readArchive(file);
        } else if (SbomLocator.isCompressed(file)) {
            try (InputStream in = new GZIPInputStream(Files.newInputStream(file))) {
                bom = BomReader.readBom(in);
            } catch (IOException e) {
                throw new IllegalArgumentException("Cannot read the compressed SBOM " + file + ": " + e.getMessage(), e);
            }
        } else {
            bom = BomReader.readBom(file);
        }
        if (bom == null) {
            throw new IllegalArgumentException("Not a valid CycloneDX document: " + file);
        }
        return read(bom);
    }

    private static Bom readArchive(final Path jar) {
        try (ZipFile zip = new ZipFile(jar.toFile())) {
            for (String name : new String[] { SbomLocator.SBOM_FILE, SbomLocator.COMPRESSED_SBOM_FILE }) {
                final ZipEntry entry = zip.getEntry(SbomLocator.JAR_SBOM_DIRECTORY + name);
                if (entry != null && !entry.isDirectory()) {
                    try (InputStream in = zip.getInputStream(entry)) {
                        final Bom bom = BomReader.readBom(name.endsWith(".gz") ? new GZIPInputStream(in) : in);
                        if (bom == null) {
                            throw new IllegalArgumentException("Not a valid CycloneDX document: " + jar + "!/"
                                    + entry.getName());
                        }
                        return bom;
                    }
                }
            }
        } catch (IOException e) {
            throw new IllegalArgumentException("Cannot read the SBOM of " + jar + ": " + e.getMessage(), e);
        }
        throw new IllegalArgumentException("No " + SbomLocator.JAR_SBOM_DIRECTORY + SbomLocator.SBOM_FILE + " or "
                + SbomLocator.JAR_SBOM_DIRECTORY + SbomLocator.COMPRESSED_SBOM_FILE + " found in " + jar);
    }

    /**
     * @param bom the CycloneDX document
     * @return the SBOM
     */
    public static ScannedSbom read(final Bom bom) {
        final List<SbomComponent> components = new ArrayList<>();
        final Owners owners = new Owners(bom);
        collect(bom.getComponents(), "", "", null, owners, components);

        final List<SbomComponent> frameworks = new ArrayList<>();
        if (bom.getComponents() != null) {
            for (Component component : bom.getComponents()) {
                if (component.getType() == Component.Type.FRAMEWORK && notEmpty(component.getCpe())) {
                    frameworks.add(toComponent(component, "", "", Owner.UNKNOWN));
                }
            }
        }
        final Component root = bom.getMetadata() == null ? null : bom.getMetadata().getComponent();
        final List<ProductCpe> declared = ProductCpes.declared(
                root == null ? null : root.getCpe(), root == null ? null : root.getName(), frameworks);
        return new ScannedSbom(bom, List.copyOf(components), new ProductCpes(declared));
    }

    /**
     * Flattens the components. A component of the top level is given its owner by {@link Owners}, a nested one belongs
     * to the owner of the component it is nested in.
     */
    private static void collect(final List<Component> source, final String parentLocation, final String parentName,
            final Owner parentOwner, final Owners owners, final List<SbomComponent> target) {
        if (source == null) {
            return;
        }
        for (Component component : source) {
            final Owner owner = parentOwner == null ? owners.of(component) : parentOwner;
            final SbomComponent converted = toComponent(component, parentLocation, parentName, owner);
            target.add(converted);
            collect(component.getComponents(), converted.location(),
                    converted.displayName().isEmpty() ? converted.bomRef() : converted.displayName(), owner, owners,
                    target);
        }
    }

    /**
     * Who ships the components of the top level, according to the SBOM of a server or of an application packaging one:
     * <ul>
     * <li>a component listed in the {@code provides} of a framework is provided by the server of that framework,</li>
     * <li>an {@code application} component is a deployment, an application of its own,</li>
     * <li>when the SBOM has such a framework, any other component is packaged with the application.</li>
     * </ul>
     * When the SBOM has no framework providing components, only a deployment has a known owner and every other
     * component keeps the unknown owner, as for the SBOM of a server alone.
     */
    private static final class Owners {

        private final Map<String, Owner> providedBy = new HashMap<>();
        private final Owner packaged;

        Owners(final Bom bom) {
            final Map<String, Component> frameworks = new HashMap<>();
            if (bom.getComponents() != null) {
                for (Component component : bom.getComponents()) {
                    if (component.getType() == Component.Type.FRAMEWORK && notEmpty(component.getBomRef())) {
                        frameworks.put(component.getBomRef(), component);
                    }
                }
            }
            if (bom.getDependencies() != null) {
                for (Dependency dependency : bom.getDependencies()) {
                    final Component framework = frameworks.get(dependency.getRef());
                    if (framework == null || dependency.getProvides() == null) {
                        continue;
                    }
                    final Owner owner = Owner.server(label(framework));
                    providedBy.put(framework.getBomRef(), owner);
                    for (BomReference provided : dependency.getProvides()) {
                        providedBy.putIfAbsent(provided.getRef(), owner);
                    }
                }
            }
            final Component root = bom.getMetadata() == null ? null : bom.getMetadata().getComponent();
            if (providedBy.isEmpty()) {
                packaged = Owner.UNKNOWN;
            } else {
                packaged = Owner.application(root == null ? "" : label(root));
            }
        }

        Owner of(final Component component) {
            final Owner provided = providedBy.get(component.getBomRef());
            if (provided != null) {
                return provided;
            }
            if (component.getType() == Component.Type.APPLICATION) {
                return Owner.application(deployment(component));
            }
            return packaged;
        }

        private static String deployment(final Component component) {
            final String group = nonNull(component.getGroup());
            final String name = nonNull(component.getName());
            return group.isEmpty() ? name : group + ":" + name;
        }

        private static String label(final Component component) {
            final String name = nonNull(component.getName());
            final String version = nonNull(component.getVersion());
            return version.isEmpty() ? name : name + " " + version;
        }
    }

    private static SbomComponent toComponent(final Component component, final String parentLocation,
            final String parentName, final Owner owner) {
        String group = nonNull(component.getGroup());
        String name = nonNull(component.getName());
        String version = nonNull(component.getVersion());
        final String purl = nonNull(component.getPurl());
        Ecosystem ecosystem = Ecosystem.MAVEN;
        if (!purl.isEmpty()) {
            try {
                final Purl parsed = Purl.parse(purl);
                ecosystem = Ecosystem.fromPurlType(parsed.getType());
                group = group.isEmpty() ? nonNull(parsed.getNamespace()) : group;
                name = name.isEmpty() ? parsed.getName() : name;
                version = version.isEmpty() ? nonNull(parsed.getVersion()) : version;
            } catch (IllegalArgumentException e) {
                // Not a usable purl: the component keeps the coordinates it declares
            }
        }
        String bomRef = component.getBomRef();
        if (!notEmpty(bomRef)) {
            bomRef = notEmpty(purl) ? purl : name;
        }
        return new SbomComponent(bomRef, group, name, version, purl, nonNull(component.getCpe()), ecosystem,
                location(component, parentLocation), parentName, owner);
    }

    private static String location(final Component component, final String parentLocation) {
        if (component.getEvidence() != null && component.getEvidence().getOccurrences() != null
                && !component.getEvidence().getOccurrences().isEmpty()) {
            final Occurrence first = component.getEvidence().getOccurrences().get(0);
            if (notEmpty(first.getLocation())) {
                return first.getLocation();
            }
        }
        return parentLocation;
    }

    private static boolean notEmpty(final String value) {
        return value != null && !value.isEmpty();
    }

    private static String nonNull(final String value) {
        return value == null ? "" : value;
    }
}
