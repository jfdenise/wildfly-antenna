/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.deployment;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.wildfly.cve.scanner.deployment.ModuleDependency.Group;

class ServerCheckAndReportTest {

    private static ModuleDependency dependency(final Group group, final String name, final boolean export,
            final boolean optional) {
        return new ModuleDependency(group, name, optional, export, false);
    }

    private static ModuleCollection collection(final String version, final Map<String, String> notCollected,
            final DeploymentModules... deployments) {
        return new ModuleCollection(new ServerInfo("WildFly", version, "running"), List.of(deployments), notCollected);
    }

    private static DeploymentModules deployment(final String name) {
        return new DeploymentModules(name, "deployment." + name, List.of(), List.of());
    }

    @Test
    void sameServerHasNoWarning() {
        assertThat(ServerCheck.compare("42.0.1.Final", List.of("a.war"), collection("42.0.1.Final", Map.of(), deployment("a.war"))))
                .isEmpty();
    }

    @Test
    void aDifferentVersionIsAWarning() {
        assertThat(ServerCheck.compare("42.0.0.Final", null, collection("42.0.1.Final", Map.of())))
                .singleElement().asString().contains("42.0.1.Final").contains("42.0.0.Final");
    }

    @Test
    void anUnknownVersionOnEitherSideIsAWarning() {
        assertThat(ServerCheck.compare(null, null, collection("42.0.1.Final", Map.of()))).hasSize(1);
        assertThat(ServerCheck.compare("42.0.1.Final", null, collection(null, Map.of()))).hasSize(1);
    }

    @Test
    void deploymentsMissingOnEitherSideAreWarnings() {
        final ModuleCollection server = collection("42.0.1.Final", Map.of("off.war", "not enabled"), deployment("b.war"));
        assertThat(ServerCheck.compare("42.0.1.Final", List.of("a.war", "off.war"), server)).containsExactly(
                "Deployment a.war is in the installation but not on the server",
                "Deployment b.war is on the server but not in the installation");
    }

    @Test
    void aDeploymentNotCollectedIsStillOnTheServer() {
        assertThat(ServerCheck.compare("42.0.1.Final", List.of("off.war"),
                collection("42.0.1.Final", Map.of("off.war", "not enabled")))).isEmpty();
    }

    @Test
    void aSubdeploymentThatFailedIsNotAnUnexpectedDeployment() {
        assertThat(ServerCheck.compare("42.0.1.Final", List.of("shop.ear"),
                collection("42.0.1.Final", Map.of("shop.ear/web.war", "no answer"), deployment("shop.ear")))).isEmpty();
    }

    @Test
    void anUnnamedContentOfTheRepositoryIsNotCompared() {
        assertThat(ServerCheck.compare("42.0.1.Final", List.of("content:0a1b2c"),
                collection("42.0.1.Final", Map.of()))).isEmpty();
    }

    @Test
    void reportsOneLineByDeploymentAndTheOnesNotCollected() {
        final DeploymentModules web = new DeploymentModules("web.war", "deployment.shop.ear.web.war",
                List.of(dependency(Group.SYSTEM, "a:main", false, false), dependency(Group.LOCAL, "deployment.shop.ear:main", false, false)),
                List.of());
        final DeploymentModules ear = new DeploymentModules("shop.ear", "deployment.shop.ear",
                List.of(dependency(Group.SYSTEM, "a:main", false, false), dependency(Group.SYSTEM, "a:main", true, false),
                        dependency(Group.USER, "b:main", false, true)),
                List.of(web));

        final List<String> lines = ModulesReport.lines(collection("42.0.1.Final", Map.of("batch.jar", "not enabled"), ear), false);

        assertThat(lines).hasSize(4);
        assertThat(lines.get(0)).isEqualTo("Deployment Modules:");
        // The same name twice counts once
        assertThat(lines.get(1)).contains("shop.ear").contains("2 modules").contains("system 1, local 0, user 1");
        assertThat(lines.get(2)).contains("web.war").contains("2 modules").contains("system 1, local 1, user 0");
        assertThat(lines.get(3)).contains("batch.jar").contains("not collected: not enabled");
    }

    @Test
    void verboseListsTheModulesWithTheirFlags() {
        final DeploymentModules ear = new DeploymentModules("a.war", "deployment.a.war",
                List.of(dependency(Group.SYSTEM, "x:main", true, false), dependency(Group.USER, "y:main", false, true)),
                List.of());

        final List<String> lines = ModulesReport.lines(collection("1", Map.of(), ear), true);

        assertThat(lines).contains("    system:", "      x:main (export)", "    user:", "      y:main (optional)");
    }

    @Test
    void aServerWithoutDeploymentSaysSo() {
        assertThat(ModulesReport.lines(collection("1", Map.of()), false)).contains("  no deployment");
    }
}
