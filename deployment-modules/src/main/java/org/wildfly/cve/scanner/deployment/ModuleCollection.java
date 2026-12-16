/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.deployment;

import java.util.List;
import java.util.Map;

/**
 * The modules of the deployments of a running server.
 *
 * @param server the server that answered
 * @param deployments the deployments that were collected
 * @param notCollected the deployments, or sub-deployments ({@code shop.ear/web.war}), that could not be collected, with
 *        the reason: this is "unknown", never "no dependency"
 */
public record ModuleCollection(ServerInfo server, List<DeploymentModules> deployments,
        Map<String, String> notCollected) {

    public ModuleCollection {
        deployments = List.copyOf(deployments);
        notCollected = Map.copyOf(notCollected);
    }
}
