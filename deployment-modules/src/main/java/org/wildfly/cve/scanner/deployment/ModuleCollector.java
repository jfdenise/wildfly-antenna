/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.deployment;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.jboss.as.controller.client.helpers.Operations;
import org.jboss.dmr.ModelNode;
import org.jboss.dmr.Property;
import org.wildfly.cve.scanner.ScanLog;

/**
 * Asks a running standalone server, with the {@code list-modules} operation, which modules each of its deployments
 * depends on. Everything it does is a read: nothing is deployed, enabled or changed.
 * <p>
 * The server is the authority on what a deployment depends on (implicit dependencies of the subsystems,
 * {@code Dependencies:} of the manifest, {@code jboss-deployment-structure.xml}, ...), so nothing of it is computed here.
 */
public final class ModuleCollector {

    private static final String SERVER_RUNNING = "running";

    private final ManagementExecutor executor;
    private final ScanLog log;

    /**
     * @param executor executes the operations on the server
     * @param log receives the progress and the problems
     */
    public ModuleCollector(final ManagementExecutor executor, final ScanLog log) {
        this.executor = executor;
        this.log = log;
    }

    /**
     * Collects the modules of every deployment of the server.
     *
     * @return the modules of the deployments that could be collected, and the reason for those that could not
     * @throws ManagementException if the server cannot be reached, is not a standalone server in normal mode, or fails
     *         to list its deployments. A deployment that fails does not fail the collection
     */
    public ModuleCollection collect() {
        final ServerInfo server = readServer();
        final List<String> names = readNames(Operations.createOperation("read-children-names"), "deployment");
        log.progress("Server " + describe(server) + ": " + names.size() + " deployments");
        final List<DeploymentModules> deployments = new ArrayList<>();
        final Map<String, String> notCollected = new LinkedHashMap<>();
        for (String name : names) {
            try {
                collect(name, deployments, notCollected);
            } catch (ManagementException e) {
                log.warn("Deployment " + name + " not collected: " + e.getMessage());
                notCollected.put(name, e.getMessage());
            }
        }
        return new ModuleCollection(server, deployments, notCollected);
    }

    private ServerInfo readServer() {
        final ModelNode operation = Operations.createReadResourceOperation(new ModelNode().setEmptyList());
        operation.get("include-runtime").set(true);
        final ModelNode root = result(executor.execute(operation), "reading the server");
        final String processType = text(root, "process-type");
        if (processType != null && !"Server".equals(processType)) {
            throw new ManagementException("Not a server but a " + processType + ", only a standalone server is supported");
        }
        final String launchType = text(root, "launch-type");
        if (launchType != null && !"STANDALONE".equals(launchType)) {
            throw new ManagementException("Launch type " + launchType + ", only a standalone server is supported");
        }
        final String runningMode = text(root, "running-mode");
        if (runningMode != null && !"NORMAL".equals(runningMode)) {
            throw new ManagementException("Running mode " + runningMode
                    + ", the modules of the deployments are only available on a server in normal mode");
        }
        final String version = text(root, "product-version") != null ? text(root, "product-version")
                : text(root, "release-version");
        final ServerInfo server = new ServerInfo(text(root, "product-name"), version, text(root, "server-state"));
        if (server.serverState() != null && !SERVER_RUNNING.equals(server.serverState())) {
            log.warn("The server state is " + server.serverState() + ", not " + SERVER_RUNNING
                    + ": the dependencies of the deployments may change");
        }
        return server;
    }

    private void collect(final String name, final List<DeploymentModules> deployments,
            final Map<String, String> notCollected) {
        final ModelNode address = Operations.createAddress("deployment", name);
        final ModelNode read = Operations.createReadResourceOperation(address);
        read.get("include-runtime").set(true);
        final ModelNode deployment = result(executor.execute(read), "reading deployment " + name);
        if (deployment.hasDefined("enabled") && !deployment.get("enabled").asBoolean()) {
            notCollected.put(name, "not enabled");
            return;
        }
        final String runtimeName = deployment.hasDefined("runtime-name") ? deployment.get("runtime-name").asString() : name;

        final ModelNode children = Operations.createOperation("read-children-names", address);
        children.get("child-type").set("subdeployment");
        final List<String> subdeployments = names(result(executor.execute(children), "reading the sub-deployments of " + name));

        // One composite for the deployment and its sub-deployments, so they are answered by the same state of the server
        final ModelNode composite = Operations.createCompositeOperation();
        composite.get("rollback-on-runtime-failure").set(false);
        final List<ModelNode> steps = new ArrayList<>();
        steps.add(listModules(address));
        for (String subdeployment : subdeployments) {
            steps.add(listModules(Operations.createAddress("deployment", name, "subdeployment", subdeployment)));
        }
        steps.forEach(step -> composite.get("steps").add(step));
        final ModelNode response = executor.execute(composite);
        if (!response.hasDefined("result")) {
            throw new ManagementException(failure(response, "listing the modules of " + name));
        }

        final String module = "deployment." + runtimeName;
        final ModelNode main = step(response, 1, name, notCollected);
        if (main == null) {
            return;
        }
        final List<DeploymentModules> collectedSubs = new ArrayList<>();
        for (int i = 0; i < subdeployments.size(); i++) {
            final ModelNode sub = step(response, i + 2, name + "/" + subdeployments.get(i), notCollected);
            if (sub != null) {
                collectedSubs.add(new DeploymentModules(subdeployments.get(i), module + "." + subdeployments.get(i),
                        parse(sub), List.of()));
            }
        }
        deployments.add(new DeploymentModules(name, module, parse(main), collectedSubs));
    }

    private static ModelNode listModules(final ModelNode address) {
        final ModelNode operation = Operations.createOperation("list-modules", address);
        operation.get("verbose").set(true);
        return operation;
    }

    /**
     * @return the result of a step of the composite, or {@code null} after recording why there is none
     */
    private ModelNode step(final ModelNode response, final int index, final String label,
            final Map<String, String> notCollected) {
        final ModelNode step = response.get("result").get("step-" + index);
        String reason = null;
        if (!step.isDefined()) {
            reason = "no answer";
        } else if (!Operations.isSuccessfulOutcome(step)) {
            reason = failure(step, "listing the modules");
        } else if (!step.hasDefined("result")) {
            // The operation answers nothing when it cannot list them, which is not an empty list of modules
            reason = "the server returned no modules";
        }
        if (reason != null) {
            log.warn("Deployment " + label + " not collected: " + reason);
            notCollected.put(label, reason);
            return null;
        }
        return step.get("result");
    }

    /**
     * Reads the result of {@code list-modules}: three lists of {@code {name, optional, export, import-services}}. A name
     * can be listed more than once, identical entries are kept once.
     */
    static List<ModuleDependency> parse(final ModelNode result) {
        final Set<ModuleDependency> dependencies = new LinkedHashSet<>();
        for (ModuleDependency.Group group : ModuleDependency.Group.values()) {
            if (!result.hasDefined(group.attribute())) {
                continue;
            }
            for (ModelNode entry : result.get(group.attribute()).asList()) {
                dependencies.add(new ModuleDependency(group, ModuleDependency.normalize(entry.get("name").asString()),
                        entry.hasDefined("optional") && entry.get("optional").asBoolean(),
                        entry.hasDefined("export") && entry.get("export").asBoolean(),
                        entry.hasDefined("import-services") && entry.get("import-services").asBoolean()));
            }
        }
        return List.copyOf(dependencies);
    }

    private List<String> readNames(final ModelNode operation, final String childType) {
        operation.get("child-type").set(childType);
        return names(result(executor.execute(operation), "listing the " + childType + "s"));
    }

    private static List<String> names(final ModelNode list) {
        final List<String> names = new ArrayList<>();
        if (list.isDefined()) {
            list.asList().forEach(n -> names.add(n.asString()));
        }
        return names;
    }

    private static ModelNode result(final ModelNode response, final String what) {
        if (!Operations.isSuccessfulOutcome(response)) {
            throw new ManagementException(failure(response, what));
        }
        return Operations.readResult(response);
    }

    private static String failure(final ModelNode response, final String what) {
        final ModelNode description = response.hasDefined("failure-description") ? response.get("failure-description")
                : null;
        // A failure of a step is a string, the one of a composite a property list
        final String text = description == null ? "no failure description"
                : description.getType() == org.jboss.dmr.ModelType.OBJECT
                        ? description.asPropertyList().stream().map(Property::getValue).map(ModelNode::asString)
                                .findFirst().orElse(description.asString())
                        : description.asString();
        return "Failed " + what + ": " + text;
    }

    private static String text(final ModelNode node, final String name) {
        return node.hasDefined(name) ? node.get(name).asString() : null;
    }

    private static String describe(final ServerInfo server) {
        return (server.productName() == null ? "WildFly" : server.productName())
                + (server.productVersion() == null ? "" : " " + server.productVersion())
                + (server.serverState() == null ? "" : ", " + server.serverState());
    }
}
