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
import java.util.List;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import dev.cyberstamp.maven.assembly.sbom.BomReader;
import dev.cyberstamp.maven.assembly.sbom.Purl;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.wildfly.cve.scanner.model.Ecosystem;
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
        collect(bom.getComponents(), "", "", components);

        final List<SbomComponent> frameworks = new ArrayList<>();
        if (bom.getComponents() != null) {
            for (Component component : bom.getComponents()) {
                if (component.getType() == Component.Type.FRAMEWORK && notEmpty(component.getCpe())) {
                    frameworks.add(toComponent(component, ""));
                }
            }
        }
        final Component root = bom.getMetadata() == null ? null : bom.getMetadata().getComponent();
        final List<ProductCpe> declared = ProductCpes.declared(
                root == null ? null : root.getCpe(), root == null ? null : root.getName(), frameworks);
        return new ScannedSbom(bom, List.copyOf(components), new ProductCpes(declared));
    }

    private static void collect(final List<Component> source, final String parentLocation, final String parentName,
            final List<SbomComponent> target) {
        if (source == null) {
            return;
        }
        for (Component component : source) {
            final SbomComponent converted = toComponent(component, parentLocation, parentName);
            target.add(converted);
            collect(component.getComponents(), converted.location(),
                    converted.displayName().isEmpty() ? converted.bomRef() : converted.displayName(), target);
        }
    }

    private static SbomComponent toComponent(final Component component, final String parentLocation) {
        return toComponent(component, parentLocation, "");
    }

    private static SbomComponent toComponent(final Component component, final String parentLocation,
            final String parentName) {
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
                location(component, parentLocation), parentName);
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
