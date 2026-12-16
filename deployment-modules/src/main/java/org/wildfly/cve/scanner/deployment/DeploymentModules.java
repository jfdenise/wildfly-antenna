/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.deployment;

import java.util.List;

/**
 * The modules a deployment, or a sub-deployment, depends on.
 *
 * @param name the name of the deployment, for a sub-deployment its own name ({@code web.war}, not {@code shop.ear})
 * @param module the module of the deployment ({@code deployment.orders.war}, {@code deployment.shop.ear.web.war})
 * @param dependencies the dependencies, without duplicates, in the order of the server (by name, group by group)
 * @param subdeployments the sub-deployments, for an archive that has some
 */
public record DeploymentModules(String name, String module, List<ModuleDependency> dependencies,
        List<DeploymentModules> subdeployments) {

    public DeploymentModules {
        dependencies = List.copyOf(dependencies);
        subdeployments = List.copyOf(subdeployments);
    }

    /**
     * @param group the group of dependencies
     * @return the dependencies of the group
     */
    public List<ModuleDependency> dependencies(final ModuleDependency.Group group) {
        return dependencies.stream().filter(d -> d.group() == group).toList();
    }
}
