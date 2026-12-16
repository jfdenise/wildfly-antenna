/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.deployment;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Compares the server that was asked with the SBOM that is scanned. They can differ (an installation scanned on the
 * disk and a server that was updated and not restarted, a bootable JAR scanned before it was started), in which case the
 * modules of the deployments would be matched to the wrong artifacts.
 * <p>
 * A difference is a warning, not an error: an installation that is not started with all its deployments is a legitimate
 * case, and the scanner cannot know which side is right.
 */
public final class ServerCheck {

    private ServerCheck() {
    }

    /**
     * @param sbomVersion the version of the main component of the SBOM, {@code null} if it has none
     * @param sbomDeployments the names of the deployments found on the disk, {@code null} if they are not known (only an
     *        installation tells them), in which case they are not compared
     * @param collection what the server answered
     * @return the warnings, none if the server is the one of the SBOM
     */
    public static List<String> compare(final String sbomVersion, final Collection<String> sbomDeployments,
            final ModuleCollection collection) {
        final List<String> warnings = new ArrayList<>();
        final String serverVersion = collection.server().productVersion();
        if (sbomVersion == null || serverVersion == null) {
            warnings.add("The version of the " + (sbomVersion == null ? "SBOM" : "server")
                    + " is not known, the modules of the deployments may not match its components");
        } else if (!Objects.equals(sbomVersion, serverVersion)) {
            warnings.add("The server is " + serverVersion + " but the SBOM is " + sbomVersion
                    + ", the modules of the deployments may not match its components");
        }
        if (sbomDeployments != null) {
            final Set<String> server = new LinkedHashSet<>();
            collection.deployments().forEach(d -> server.add(d.name()));
            server.addAll(collection.notCollected().keySet());
            for (String name : sbomDeployments) {
                // A content found in the repository whose name the configuration does not give (DeploymentFinder): it has
                // no name that could be compared with the one of the server
                if (!name.startsWith("content:") && !server.contains(name)) {
                    warnings.add("Deployment " + name + " is in the installation but not on the server");
                }
            }
            for (String name : server) {
                if (!name.contains("/") && !sbomDeployments.contains(name)) {
                    warnings.add("Deployment " + name + " is on the server but not in the installation");
                }
            }
        }
        return warnings;
    }
}
