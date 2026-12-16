/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.sbom;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import dev.cyberstamp.maven.assembly.sbom.Purl;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Evidence;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.wildfly.cve.scanner.ScanLog;

/**
 * Adds the deployments of an installation to its SBOM, each one as an {@code application} component that contains its
 * Maven libraries. It is not a complete SBOM of the deployments, only what is needed to look for their vulnerabilities:
 * the coordinates of the libraries, read from the descriptors Maven puts in the jars (see
 * {@link DeploymentLibraries}).
 * <p>
 * The reader of the SBOM then attributes these components to the deployment (see {@link SbomReader}), so the findings
 * tell that they are fixed by the developers of the application, not by updating the server.
 */
public final class DeploymentSbom {

    private DeploymentSbom() {
    }

    /**
     * Adds the deployments found in an installation to the document, if there is any.
     *
     * @param bom the SBOM of the installation, modified
     * @param installation the installation directory
     * @param log receives the progress and the problems
     * @return the number of deployments added
     */
    public static int addDeployments(final Bom bom, final Path installation, final ScanLog log) {
        final List<DeploymentFinder.Deployment> deployments = DeploymentFinder.find(installation, log);
        if (deployments.isEmpty()) {
            return 0;
        }
        int added = 0;
        int libraries = 0;
        for (DeploymentFinder.Deployment deployment : deployments) {
            final DeploymentLibraries.Result result;
            try {
                result = DeploymentLibraries.scan(deployment.path(), deployment.name());
            } catch (IOException | RuntimeException e) {
                log.warn("Deployment " + deployment.name() + " not scanned: " + e.getMessage());
                continue;
            }
            bom.addComponent(toComponent(deployment, result));
            added++;
            libraries += result.libraries().size();
            log.info("Deployment " + deployment.name() + ": " + result.libraries().size() + " libraries");
            if (!result.unidentified().isEmpty()) {
                log.warn("Deployment " + deployment.name() + ": " + result.unidentified().size()
                        + " jars have no Maven descriptor (META-INF/maven/*/*/pom.properties), their vulnerabilities "
                        + "are not looked up: " + String.join(", ", result.unidentified()));
            }
        }
        log.info("Added " + added + " deployments with " + libraries + " libraries to the scan");
        return added;
    }

    private static Component toComponent(final DeploymentFinder.Deployment deployment,
            final DeploymentLibraries.Result result) {
        final Component component = new Component();
        component.setType(Component.Type.APPLICATION);
        component.setBomRef("deployment:" + deployment.name());
        component.setName(deployment.name());
        if (result.self() != null) {
            component.setVersion(result.self().version());
        }
        final List<Component> nested = new ArrayList<>();
        for (DeploymentLibraries.Library library : result.libraries()) {
            nested.add(toComponent(deployment.name(), library));
        }
        if (!nested.isEmpty()) {
            component.setComponents(nested);
        }
        return component;
    }

    private static Component toComponent(final String deployment, final DeploymentLibraries.Library library) {
        final Component component = new Component();
        component.setType(Component.Type.LIBRARY);
        component.setGroup(library.group());
        component.setName(library.artifact());
        component.setVersion(library.version());
        final String purl = Purl.maven(library.group(), library.artifact(), library.version()).toString();
        component.setPurl(purl);
        // The same library can be in several deployments, or in the server: each occurrence is its own component
        component.setBomRef(deployment + "!" + purl + "@" + library.location());
        final Occurrence occurrence = new Occurrence();
        occurrence.setLocation(library.location());
        final Evidence evidence = new Evidence();
        evidence.setOccurrences(List.of(occurrence));
        component.setEvidence(evidence);
        if (!library.bundled().isEmpty()) {
            final List<Component> bundled = new ArrayList<>();
            for (DeploymentLibraries.Library inner : library.bundled()) {
                bundled.add(toComponent(deployment, inner));
            }
            component.setComponents(bundled);
        }
        return component;
    }
}
