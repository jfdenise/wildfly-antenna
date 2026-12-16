/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.deployment;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.wildfly.cve.scanner.deployment.ModuleDependency.Group;

/**
 * Renders what was collected from a server, one line by deployment.
 */
public final class ModulesReport {

    private ModulesReport() {
    }

    /**
     * @param collection what the server answered
     * @param verbose whether to list the modules after each deployment, grouped as the server groups them, with their
     *        {@code optional} and {@code export} flags
     * @return the lines to display
     */
    public static List<String> lines(final ModuleCollection collection, final boolean verbose) {
        final List<String> lines = new ArrayList<>();
        lines.add("Deployment Modules:");
        final int width = width(collection);
        for (DeploymentModules deployment : collection.deployments()) {
            add(lines, deployment, "  ", width, verbose);
            for (DeploymentModules sub : deployment.subdeployments()) {
                add(lines, sub, "    ", width, verbose);
            }
        }
        for (Map.Entry<String, String> entry : collection.notCollected().entrySet()) {
            lines.add("  " + pad(entry.getKey(), width + 2) + "not collected: " + entry.getValue());
        }
        if (collection.deployments().isEmpty() && collection.notCollected().isEmpty()) {
            lines.add("  no deployment");
        }
        return lines;
    }

    private static void add(final List<String> lines, final DeploymentModules deployment, final String indent,
            final int width, final boolean verbose) {
        lines.add(indent + pad(deployment.name(), width + 4 - indent.length()) + names(deployment, null).size()
                + " modules  (system " + names(deployment, Group.SYSTEM).size() + ", local "
                + names(deployment, Group.LOCAL).size() + ", user " + names(deployment, Group.USER).size() + ")");
        if (verbose) {
            for (Group group : Group.values()) {
                final List<ModuleDependency> dependencies = deployment.dependencies(group);
                if (dependencies.isEmpty()) {
                    continue;
                }
                lines.add(indent + "  " + group.name().toLowerCase(java.util.Locale.ROOT) + ":");
                for (ModuleDependency dependency : dependencies) {
                    lines.add(indent + "    " + dependency.name() + (dependency.export() ? " (export)" : "")
                            + (dependency.optional() ? " (optional)" : ""));
                }
            }
        }
    }

    /** The distinct names of the dependencies, of a group or of all of them. */
    private static Set<String> names(final DeploymentModules deployment, final Group group) {
        final Set<String> names = new LinkedHashSet<>();
        deployment.dependencies().stream().filter(d -> group == null || d.group() == group)
                .forEach(d -> names.add(d.name()));
        return names;
    }

    private static int width(final ModuleCollection collection) {
        int width = 0;
        for (DeploymentModules deployment : collection.deployments()) {
            width = Math.max(width, deployment.name().length());
            for (DeploymentModules sub : deployment.subdeployments()) {
                width = Math.max(width, sub.name().length() + 2);
            }
        }
        for (String name : collection.notCollected().keySet()) {
            width = Math.max(width, name.length());
        }
        return width;
    }

    private static String pad(final String text, final int width) {
        return text.length() >= width ? text + " " : text + " ".repeat(width - text.length());
    }
}
