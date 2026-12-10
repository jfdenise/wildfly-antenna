/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.sbom;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * Finds the SBOM to scan, given either the SBOM itself or the installation containing it.
 * <p>
 * In a directory, the SBOM is the file {@value #SBOM_FILE} or, when there is none, its compressed form
 * {@value #COMPRESSED_SBOM_FILE}, as written by the provisioning tools.
 */
public final class SbomLocator {

    /**
     * The name of the SBOM in an installation.
     */
    public static final String SBOM_FILE = "sbom.cdx.json";

    /**
     * The name of the compressed SBOM in an installation.
     */
    public static final String COMPRESSED_SBOM_FILE = "sbom.cdx.json.gz";

    private static final List<String> CANDIDATES = List.of(SBOM_FILE, COMPRESSED_SBOM_FILE);

    private SbomLocator() {
    }

    /**
     * @param input an SBOM file, or a directory containing {@value #SBOM_FILE} or {@value #COMPRESSED_SBOM_FILE}
     * @return the SBOM file
     * @throws IllegalArgumentException if the input does not exist, or is a directory with no SBOM
     */
    public static Path locate(final Path input) {
        if (Files.isRegularFile(input)) {
            return input;
        }
        if (Files.isDirectory(input)) {
            for (String candidate : CANDIDATES) {
                final Path file = input.resolve(candidate);
                if (Files.isRegularFile(file)) {
                    return file;
                }
            }
            throw new IllegalArgumentException("No " + SBOM_FILE + " or " + COMPRESSED_SBOM_FILE + " found in " + input);
        }
        throw new IllegalArgumentException("SBOM file or directory not found: " + input);
    }

    /**
     * @param sbom an SBOM file
     * @return {@code true} if the file is gzip compressed, according to its name
     */
    public static boolean isCompressed(final Path sbom) {
        return sbom.getFileName().toString().endsWith(".gz");
    }
}
