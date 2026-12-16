/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.deployment;

/**
 * A module a deployment depends on, as reported by the {@code list-modules} operation of the server.
 *
 * @param group who added the dependency
 * @param name the module as {@code name:slot}, comparable to the {@code jboss-modules:module} property of an SBOM
 * @param optional whether the dependency is optional
 * @param export whether the deployment re-exports the module
 * @param importServices whether the services of the module are imported
 */
public record ModuleDependency(Group group, String name, boolean optional, boolean export, boolean importServices) {

    /**
     * The groups of dependencies of {@code list-modules}.
     */
    public enum Group {
        /** Added implicitly by the server (subsystems, global modules, global directory). */
        SYSTEM("system-dependencies"),
        /** Other parts of the deployment: parent, {@code EAR/lib}, other sub-deployments. */
        LOCAL("local-dependencies"),
        /** Declared by the user: {@code Dependencies:} of the manifest, {@code jboss-deployment-structure.xml}. */
        USER("user-dependencies");

        private final String attribute;

        Group(final String attribute) {
            this.attribute = attribute;
        }

        /**
         * @return the name of the group in the result of {@code list-modules}
         */
        public String attribute() {
            return attribute;
        }
    }

    /**
     * Normalises the name of a module as {@code list-modules} writes it: {@code module}, or {@code module:slot} when the
     * slot is not {@code main}.
     *
     * @param name the name
     * @return {@code module:slot}
     */
    public static String normalize(final String name) {
        return name.indexOf(':') < 0 ? name + ":main" : name;
    }
}
