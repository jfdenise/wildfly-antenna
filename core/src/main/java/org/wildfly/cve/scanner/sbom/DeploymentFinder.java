/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.sbom;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.wildfly.cve.scanner.ScanLog;
import org.xml.sax.SAXException;

/**
 * Finds the deployments of a standalone server installation: the ones of the {@code standalone/deployments} directory
 * and the ones of the content repository ({@code standalone/data/content}), where the management operations store them.
 * <p>
 * The content repository names its entries after the hash of their content, the names of the deployments come from the
 * {@code standalone*.xml} configuration files.
 */
final class DeploymentFinder {

    /** A deployment: an archive, or an exploded archive (a directory). */
    record Deployment(String name, Path path) {
    }

    private static final String STANDALONE = "standalone";
    private static final Set<String> EXTENSIONS = Set.of(".war", ".ear", ".jar", ".rar", ".sar");

    private DeploymentFinder() {
    }

    /**
     * @param installation the installation directory
     * @param log receives the problems
     * @return the deployments, empty if the installation has none
     */
    static List<Deployment> find(final Path installation, final ScanLog log) {
        final Path standalone = installation.resolve(STANDALONE);
        final List<Deployment> deployments = new ArrayList<>();
        deployments.addAll(inDeploymentsDirectory(standalone.resolve("deployments"), log));
        deployments.addAll(inContentRepository(standalone, log));
        return deployments;
    }

    private static List<Deployment> inDeploymentsDirectory(final Path directory, final ScanLog log) {
        final List<Deployment> found = new ArrayList<>();
        if (!Files.isDirectory(directory)) {
            return found;
        }
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(directory)) {
            for (Path entry : entries) {
                final String name = entry.getFileName().toString();
                final String lower = name.toLowerCase(Locale.ROOT);
                // The marker files (app.war.deployed, ...) have another extension
                if (!name.startsWith(".") && EXTENSIONS.stream().anyMatch(lower::endsWith) && isDeployment(entry)) {
                    found.add(new Deployment(name, entry));
                }
            }
        } catch (IOException e) {
            log.warn("Cannot list the deployments in " + directory + ": " + e.getMessage());
        }
        found.sort(Comparator.comparing(Deployment::name));
        return found;
    }

    private static List<Deployment> inContentRepository(final Path standalone, final ScanLog log) {
        final List<Deployment> found = new ArrayList<>();
        final Path repository = standalone.resolve("data").resolve("content");
        if (!Files.isDirectory(repository)) {
            return found;
        }
        final Map<String, String> names = namesByHash(standalone.resolve("configuration"), log);
        try (DirectoryStream<Path> prefixes = Files.newDirectoryStream(repository, Files::isDirectory)) {
            for (Path prefix : prefixes) {
                try (DirectoryStream<Path> hashes = Files.newDirectoryStream(prefix, Files::isDirectory)) {
                    for (Path hash : hashes) {
                        final Path content = hash.resolve("content");
                        // The repository also stores other content, such as the files of deployment overlays
                        if (Files.exists(content) && isDeployment(content)) {
                            final String id = prefix.getFileName().toString() + hash.getFileName();
                            found.add(new Deployment(names.getOrDefault(id, "content:" + id), content));
                        }
                    }
                }
            }
        } catch (IOException e) {
            log.warn("Cannot list the content repository " + repository + ": " + e.getMessage());
        }
        found.sort(Comparator.comparing(Deployment::name));
        return found;
    }

    private static boolean isDeployment(final Path path) {
        return Files.isDirectory(path) || SbomLocator.isArchive(path);
    }

    /**
     * @return the names of the deployments of the configuration files, by the SHA-1 of their content
     */
    private static Map<String, String> namesByHash(final Path configuration, final ScanLog log) {
        final Map<String, String> names = new HashMap<>();
        if (!Files.isDirectory(configuration)) {
            return names;
        }
        try (DirectoryStream<Path> files = Files.newDirectoryStream(configuration, "standalone*.xml")) {
            for (Path file : files) {
                try {
                    readNames(file, names);
                } catch (IOException | SAXException | ParserConfigurationException e) {
                    log.warn("Cannot read the deployments of " + file + ": " + e.getMessage());
                }
            }
        } catch (IOException e) {
            log.warn("Cannot list the configuration files in " + configuration + ": " + e.getMessage());
        }
        return names;
    }

    private static void readNames(final Path file, final Map<String, String> names)
            throws IOException, SAXException, ParserConfigurationException {
        final DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        final Document document = factory.newDocumentBuilder().parse(file.toFile());
        final NodeList deployments = document.getElementsByTagNameNS("*", "deployment");
        for (int i = 0; i < deployments.getLength(); i++) {
            final Element deployment = (Element) deployments.item(i);
            final NodeList contents = deployment.getElementsByTagNameNS("*", "content");
            if (contents.getLength() == 0) {
                continue;
            }
            final String hash = ((Element) contents.item(0)).getAttribute("sha1");
            if (!hash.isEmpty() && !deployment.getAttribute("name").isEmpty()) {
                names.putIfAbsent(hash.toLowerCase(Locale.ROOT), deployment.getAttribute("name"));
            }
        }
    }
}
