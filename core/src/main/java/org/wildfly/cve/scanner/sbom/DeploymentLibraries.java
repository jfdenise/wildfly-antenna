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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Finds the Maven libraries of a deployment, which is all that is needed to look for its vulnerabilities.
 * <p>
 * A library is identified by the {@code META-INF/maven/<groupId>/<artifactId>/pom.properties} descriptor Maven puts in
 * the jars it builds. No Maven repository is needed, nothing is resolved or downloaded: the archives, including the ones
 * nested in others ({@code WEB-INF/lib}, the modules of an EAR), are read in a stream, never extracted.
 * <p>
 * A jar without descriptor cannot be identified, it is reported as such and is not guessed.
 */
final class DeploymentLibraries {

    /**
     * A Maven library of a deployment.
     *
     * @param group the group id
     * @param artifact the artifact id
     * @param version the version
     * @param location where it is, in the deployment, e.g. {@code app.war!/WEB-INF/lib/lib.jar}
     * @param bundled the libraries shaded in it
     */
    record Library(String group, String artifact, String version, String location, List<Library> bundled) {

        String key() {
            return group + ":" + artifact + ":" + version;
        }
    }

    /**
     * @param self the Maven artifact the deployment is, {@code null} if it does not say
     * @param libraries the libraries of the deployment
     * @param unidentified the location of the jars without Maven descriptor
     */
    record Result(Library self, List<Library> libraries, List<String> unidentified) {
    }

    private static final int MAX_DEPTH = 5;
    private static final int MAX_ARCHIVES = 20_000;
    private static final List<String> ARCHIVES = List.of(".jar", ".war", ".ear", ".rar", ".sar");

    private final Map<String, Library> libraries = new LinkedHashMap<>();
    private final List<String> unidentified = new ArrayList<>();
    private int archives;

    private DeploymentLibraries() {
    }

    /**
     * @param deployment an archive or an exploded archive
     * @param name the name of the deployment, the root of the locations
     * @return what the deployment contains
     * @throws IOException if the deployment cannot be read
     */
    static Result scan(final Path deployment, final String name) throws IOException {
        final DeploymentLibraries scanner = new DeploymentLibraries();
        final List<Properties> own = new ArrayList<>();
        if (Files.isDirectory(deployment)) {
            scanner.walk(deployment, name, own);
        } else {
            try (ZipInputStream zip = new ZipInputStream(Files.newInputStream(deployment))) {
                own.addAll(scanner.read(zip, name, 0));
            }
        }
        final List<Library> described = coordinates(own, name);
        Library self = pick(described, name);
        final List<Library> libraries = new ArrayList<>(scanner.libraries.values());
        for (Library library : described) {
            // What a deployment bundles in its own classes, such as a shaded dependency
            if (library != self && !scanner.libraries.containsKey(library.key())) {
                libraries.add(library);
            }
        }
        return new Result(self, libraries, List.copyOf(scanner.unidentified));
    }

    private void walk(final Path root, final String name, final List<Properties> own) throws IOException {
        final List<Path> files;
        try (Stream<Path> walk = Files.walk(root)) {
            files = walk.filter(Files::isRegularFile).sorted().toList();
        }
        for (Path file : files) {
            final String relative = root.relativize(file).toString().replace('\\', '/');
            if (isDescriptor(relative)) {
                try (InputStream in = Files.newInputStream(file)) {
                    own.add(load(in));
                }
            } else if (isArchive(relative)) {
                nested(Files.newInputStream(file), name + "!/" + relative, relative, 1);
            }
        }
    }

    /**
     * @return the descriptors of the archive itself, the archives nested in it being registered as libraries
     */
    private List<Properties> read(final ZipInputStream zip, final String location, final int depth)
            throws IOException {
        final List<Properties> descriptors = new ArrayList<>();
        ZipEntry entry;
        while ((entry = zip.getNextEntry()) != null) {
            if (entry.isDirectory()) {
                continue;
            }
            final String name = entry.getName();
            if (isDescriptor(name)) {
                descriptors.add(load(zip));
            } else if (isArchive(name) && depth < MAX_DEPTH && archives++ < MAX_ARCHIVES) {
                nested(zip, location + "!/" + name, name, depth + 1);
            }
        }
        return descriptors;
    }

    /**
     * Reads an archive nested in another one, without closing the stream it is read from when that is the other
     * archive.
     */
    private void nested(final InputStream in, final String location, final String path, final int depth)
            throws IOException {
        final String file = path.substring(path.lastIndexOf('/') + 1);
        final List<Properties> descriptors;
        try {
            if (in instanceof ZipInputStream) {
                descriptors = read(new ZipInputStream(in), location, depth);
            } else {
                try (ZipInputStream zip = new ZipInputStream(in)) {
                    descriptors = read(zip, location, depth);
                }
            }
        } catch (IOException | IllegalArgumentException e) {
            // Not an archive that can be read: it is not identified
            unidentified.add(location);
            return;
        }
        final List<Library> described = coordinates(descriptors, location);
        if (described.isEmpty()) {
            if (file.toLowerCase(Locale.ROOT).endsWith(".jar")) {
                unidentified.add(location);
            }
            return;
        }
        final Library owner = pick(described, file);
        if (owner == null) {
            described.forEach(this::add);
            return;
        }
        final List<Library> bundled = described.stream().filter(l -> l != owner).toList();
        add(new Library(owner.group(), owner.artifact(), owner.version(), location, bundled));
    }

    private void add(final Library library) {
        libraries.putIfAbsent(library.key(), library);
    }

    private static List<Library> coordinates(final List<Properties> descriptors, final String location) {
        final Map<String, Library> found = new LinkedHashMap<>();
        for (Properties descriptor : descriptors) {
            final String group = descriptor.getProperty("groupId", "").trim();
            final String artifact = descriptor.getProperty("artifactId", "").trim();
            final String version = descriptor.getProperty("version", "").trim();
            if (!group.isEmpty() && !artifact.isEmpty() && !version.isEmpty()) {
                final Library library = new Library(group, artifact, version, location, List.of());
                found.putIfAbsent(library.key(), library);
            }
        }
        return new ArrayList<>(found.values());
    }

    /**
     * The library an archive is, among the ones its descriptors name: the only one when there is one, else the one the
     * name of the archive is built from ({@code artifactId-version.jar}), when it is not ambiguous. A shaded jar has a
     * descriptor for each library it bundles.
     */
    private static Library pick(final List<Library> descriptors, final String fileName) {
        if (descriptors.size() == 1) {
            return descriptors.get(0);
        }
        final String base = fileName.contains(".") ? fileName.substring(0, fileName.lastIndexOf('.')) : fileName;
        final List<Library> named = descriptors.stream()
                .filter(l -> base.equals(l.artifact()) || base.startsWith(l.artifact() + "-")).toList();
        return named.size() == 1 ? named.get(0) : null;
    }

    private static boolean isDescriptor(final String path) {
        return path.contains("META-INF/maven/") && path.endsWith("/pom.properties");
    }

    private static boolean isArchive(final String path) {
        final String lower = path.toLowerCase(Locale.ROOT);
        return ARCHIVES.stream().anyMatch(lower::endsWith);
    }

    private static Properties load(final InputStream in) throws IOException {
        final Properties properties = new Properties();
        properties.load(in);
        return properties;
    }
}
