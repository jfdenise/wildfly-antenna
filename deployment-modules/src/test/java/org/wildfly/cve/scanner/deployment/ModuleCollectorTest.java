/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.deployment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

import org.jboss.dmr.ModelNode;
import org.junit.jupiter.api.Test;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.deployment.ModuleDependency.Group;

class ModuleCollectorTest {

    private static final String ROOT = """
            {"outcome":"success","result":{"process-type":"Server","launch-type":"STANDALONE","running-mode":"NORMAL",
            "product-name":"WildFly","product-version":"42.0.1.Final","server-state":"running"}}""";

    /** Answers the operations by name and address, and records the warnings. */
    private static final class Server implements ManagementExecutor, ScanLog {

        final List<String> operations = new ArrayList<>();
        final List<String> warnings = new ArrayList<>();
        final Function<ModelNode, String> answers;

        Server(final Function<ModelNode, String> answers) {
            this.answers = answers;
        }

        @Override
        public ModelNode execute(final ModelNode operation) {
            operations.add(operation.get("operation").asString());
            final String answer = answers.apply(operation);
            if (answer == null) {
                throw new AssertionError("Unexpected " + operation);
            }
            return ModelNode.fromJSONString(answer);
        }

        @Override
        public void info(final String message) {
        }

        @Override
        public void warn(final String message) {
            warnings.add(message);
        }

        @Override
        public void debug(final String message) {
        }
    }

    private static String address(final ModelNode operation) {
        return operation.get("address").asString().replaceAll("\\s+", "");
    }

    private static String listModules(final String name, final String optional) {
        return "{\"outcome\":\"success\",\"result\":{\"system-dependencies\":[{\"name\":\"" + name
                + "\",\"optional\":false,\"export\":false,\"import-services\":true}],\"local-dependencies\":[],"
                + "\"user-dependencies\":[" + optional + "]}}";
    }

    @Test
    void collectsADeploymentAndItsSubdeployments() {
        final Server server = new Server(op -> switch (op.get("operation").asString()) {
            case "read-resource" -> address(op).equals("[]") ? ROOT
                    : "{\"outcome\":\"success\",\"result\":{\"enabled\":true,\"runtime-name\":\"shop.ear\"}}";
            case "read-children-names" -> address(op).equals("[]")
                    ? "{\"outcome\":\"success\",\"result\":[\"shop.ear\"]}"
                    : "{\"outcome\":\"success\",\"result\":[\"web.war\"]}";
            case "composite" -> "{\"outcome\":\"success\",\"result\":{"
                    + "\"step-1\":" + listModules("jakarta.ee.api", "") + ","
                    + "\"step-2\":" + listModules("org.jboss.logging", "{\"name\":\"com.h2database.h2\"}") + "}}";
            default -> null;
        });

        final ModuleCollection collection = new ModuleCollector(server, server).collect();

        assertThat(collection.server().productVersion()).isEqualTo("42.0.1.Final");
        assertThat(collection.notCollected()).isEmpty();
        assertThat(collection.deployments()).hasSize(1);
        final DeploymentModules ear = collection.deployments().get(0);
        assertThat(ear.name()).isEqualTo("shop.ear");
        assertThat(ear.module()).isEqualTo("deployment.shop.ear");
        assertThat(ear.dependencies()).containsExactly(
                new ModuleDependency(Group.SYSTEM, "jakarta.ee.api:main", false, false, true));
        final DeploymentModules web = ear.subdeployments().get(0);
        assertThat(web.name()).isEqualTo("web.war");
        assertThat(web.module()).isEqualTo("deployment.shop.ear.web.war");
        assertThat(web.dependencies(Group.USER)).extracting(ModuleDependency::name)
                .containsExactly("com.h2database.h2:main");
        assertThat(server.warnings).isEmpty();
        // The deployment and its sub-deployment are one operation, so they answer for the same state of the server
        assertThat(server.operations).containsOnlyOnce("composite");
    }

    @Test
    void aDeploymentThatIsNotEnabledIsNotCollected() {
        final Server server = new Server(op -> switch (op.get("operation").asString()) {
            case "read-resource" -> address(op).equals("[]") ? ROOT
                    : "{\"outcome\":\"success\",\"result\":{\"enabled\":false,\"runtime-name\":\"a.war\"}}";
            case "read-children-names" -> "{\"outcome\":\"success\",\"result\":[\"a.war\"]}";
            default -> null;
        });

        final ModuleCollection collection = new ModuleCollector(server, server).collect();

        assertThat(collection.deployments()).isEmpty();
        assertThat(collection.notCollected()).containsEntry("a.war", "not enabled");
        assertThat(server.operations).doesNotContain("composite");
    }

    @Test
    void anEmptyAnswerIsNotAnEmptyListOfModules() {
        final Server server = new Server(op -> switch (op.get("operation").asString()) {
            case "read-resource" -> address(op).equals("[]") ? ROOT
                    : "{\"outcome\":\"success\",\"result\":{\"enabled\":true,\"runtime-name\":\"a.war\"}}";
            case "read-children-names" -> address(op).equals("[]")
                    ? "{\"outcome\":\"success\",\"result\":[\"a.war\"]}"
                    : "{\"outcome\":\"success\",\"result\":[]}";
            case "composite" -> "{\"outcome\":\"success\",\"result\":{\"step-1\":{\"outcome\":\"success\"}}}";
            default -> null;
        });

        final ModuleCollection collection = new ModuleCollector(server, server).collect();

        assertThat(collection.deployments()).isEmpty();
        assertThat(collection.notCollected()).containsKey("a.war");
        assertThat(server.warnings).anyMatch(w -> w.contains("a.war"));
    }

    @Test
    void oneDeploymentFailingDoesNotStopTheOthers() {
        final Server server = new Server(op -> switch (op.get("operation").asString()) {
            case "read-resource" -> address(op).equals("[]") ? ROOT
                    : address(op).contains("bad.war")
                            ? "{\"outcome\":\"failed\",\"failure-description\":\"gone\"}"
                            : "{\"outcome\":\"success\",\"result\":{\"enabled\":true,\"runtime-name\":\"good.war\"}}";
            case "read-children-names" -> address(op).equals("[]")
                    ? "{\"outcome\":\"success\",\"result\":[\"bad.war\",\"good.war\"]}"
                    : "{\"outcome\":\"success\",\"result\":[]}";
            case "composite" -> "{\"outcome\":\"success\",\"result\":{\"step-1\":" + listModules("a.b", "") + "}}";
            default -> null;
        });

        final ModuleCollection collection = new ModuleCollector(server, server).collect();

        assertThat(collection.deployments()).extracting(DeploymentModules::name).containsExactly("good.war");
        assertThat(collection.notCollected()).containsOnlyKeys("bad.war");
        assertThat(collection.notCollected().get("bad.war")).contains("gone");
    }

    @Test
    void aServerThatIsNotStandaloneInNormalModeIsAnError() {
        for (String root : List.of(
                "{\"outcome\":\"success\",\"result\":{\"process-type\":\"HostController\"}}",
                "{\"outcome\":\"success\",\"result\":{\"process-type\":\"Server\",\"launch-type\":\"DOMAIN\"}}",
                "{\"outcome\":\"success\",\"result\":{\"process-type\":\"Server\",\"launch-type\":\"STANDALONE\","
                        + "\"running-mode\":\"ADMIN_ONLY\"}}")) {
            final Server server = new Server(op -> root);
            assertThatThrownBy(() -> new ModuleCollector(server, server).collect())
                    .isInstanceOf(ManagementException.class);
        }
    }

    @Test
    void aServerThatIsNotRunningIsAWarning() {
        final Server server = new Server(op -> switch (op.get("operation").asString()) {
            case "read-resource" -> ROOT.replace("\"running\"", "\"reload-required\"");
            case "read-children-names" -> "{\"outcome\":\"success\",\"result\":[]}";
            default -> null;
        });

        new ModuleCollector(server, server).collect();

        assertThat(server.warnings).anyMatch(w -> w.contains("reload-required"));
    }

    @Test
    void duplicatesAreRemovedAndNamesNormalised() {
        final ModelNode result = ModelNode.fromJSONString("""
                {"system-dependencies":[
                  {"name":"io.smallrye.config","optional":false,"export":false,"import-services":true},
                  {"name":"io.smallrye.config","optional":false,"export":false,"import-services":true},
                  {"name":"io.smallrye.config","optional":true,"export":false,"import-services":true},
                  {"name":"org.foo:slot1"}],
                 "local-dependencies":[],"user-dependencies":[{"name":"io.smallrye.config"}]}""");

        final List<ModuleDependency> dependencies = ModuleCollector.parse(result);

        assertThat(dependencies).extracting(ModuleDependency::name).containsExactly("io.smallrye.config:main",
                "io.smallrye.config:main", "org.foo:slot1", "io.smallrye.config:main");
        // The same entry twice is kept once, a different flag or group is information
        assertThat(dependencies).hasSize(4);
        assertThat(dependencies.get(1).optional()).isTrue();
    }

    @Test
    void parsesTheNonVerboseResultOfTheServer() {
        final ModelNode result = ModelNode.fromJSONString(
                "{\"system-dependencies\":[{\"name\":\"java.se\"}],\"local-dependencies\":[],\"user-dependencies\":[]}");

        assertThat(ModuleCollector.parse(result))
                .containsExactly(new ModuleDependency(Group.SYSTEM, "java.se:main", false, false, false));
    }
}
