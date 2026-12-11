/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.sbom;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * Finds the SBOM to scan, given either the SBOM itself (compressed or not), the installation containing it, or a
 * bootable JAR containing it.
 * <p>
 * In a directory, the SBOM is the file {@value #SBOM_FILE} or, when there is none, its compressed form
 * {@value #COMPRESSED_SBOM_FILE}, as written by the provisioning tools. In a bootable JAR it is the entry
 * {@value #JAR_SBOM_DIRECTORY}{@value #SBOM_FILE} or its compressed form.
 */
public final class SbomLocator {

    /**
     * The directory of a bootable JAR holding the SBOM.
     */
    public static final String JAR_SBOM_DIRECTORY = "META-INF/sbom/";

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
     * @param file a file
     * @return {@code true} if the file is a ZIP archive (a bootable JAR), according to its first bytes, whatever its
     *         name
     */
    public static boolean isArchive(final Path file) {
        if (!Files.isRegularFile(file)) {
            return false;
        }
        try (InputStream in = Files.newInputStream(file)) {
            final byte[] magic = in.readNBytes(4);
            return magic.length == 4 && magic[0] == 'P' && magic[1] == 'K' && magic[2] == 3 && magic[3] == 4;
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * @param sbom an SBOM file
     * @return {@code true} if the file is gzip compressed, according to its name or its first bytes
     */
    public static boolean isCompressed(final Path sbom) {
        if (sbom.getFileName().toString().endsWith(".gz")) {
            return true;
        }
        if (!Files.isRegularFile(sbom)) {
            return false;
        }
        try (InputStream in = Files.newInputStream(sbom)) {
            final byte[] magic = in.readNBytes(2);
            return magic.length == 2 && (magic[0] & 0xff) == 0x1f && (magic[1] & 0xff) == 0x8b;
        } catch (IOException e) {
            return false;
        }
    }
}
