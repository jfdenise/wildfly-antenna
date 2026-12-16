/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

/**
 * Who ships a component, and so who has to act when it is vulnerable.
 * <ul>
 * <li>{@link Type#SERVER}: provided by a server framework of the SBOM (its {@code provides} list). It is fixed by
 * updating the server.</li>
 * <li>{@link Type#APPLICATION}: a deployment of the SBOM ({@code application} component) and the components nested in
 * it. It is fixed by the developers of the application.</li>
 * <li>{@link Type#RUNTIME}: the JVM the server runs on. It is fixed by updating the JDK.</li>
 * <li>{@link Type#UNKNOWN}: the SBOM does not tell.</li>
 * </ul>
 *
 * @param type the kind of owner
 * @param name the name of the owner: the framework (name and version) of a server, the deployment of an application,
 *        may be empty
 */
public record Owner(Type type, String name) {

    /**
     * The kinds of owner.
     */
    public enum Type {
        SERVER, APPLICATION, RUNTIME, UNKNOWN
    }

    /** The owner of a component the SBOM says nothing about. */
    public static final Owner UNKNOWN = new Owner(Type.UNKNOWN, "");

    public Owner {
        type = type == null ? Type.UNKNOWN : type;
        name = name == null ? "" : name;
    }

    /**
     * @param name the framework providing the component, for example {@code WildFly 41.0.1.Final}
     * @return a server owner
     */
    public static Owner server(final String name) {
        return new Owner(Type.SERVER, name);
    }

    /**
     * @param name the deployment, for example {@code org.acme:app}
     * @return an application owner
     */
    public static Owner application(final String name) {
        return new Owner(Type.APPLICATION, name);
    }

    /**
     * @return the owner of the JVM the server runs on
     */
    public static Owner runtime() {
        return new Owner(Type.RUNTIME, "JVM");
    }

    /**
     * @return {@code true} if the SBOM says who ships the component
     */
    public boolean known() {
        return type != Type.UNKNOWN;
    }

    /**
     * @return a short description, for example {@code Server (WildFly 41.0.1.Final)}
     */
    public String label() {
        switch (type) {
            case SERVER:
                return name.isEmpty() ? "Server" : "Server (" + name + ")";
            case APPLICATION:
                return name.isEmpty() ? "Application" : "Application (" + name + ")";
            case RUNTIME:
                return "JVM";
            default:
                return "Other components";
        }
    }

    /**
     * @return how a vulnerability of a component of this owner is fixed, empty if the SBOM does not tell
     */
    public String action() {
        switch (type) {
            case SERVER:
                return "fixed by updating the server";
            case APPLICATION:
                return "fixed by upgrading these dependencies in the application";
            case RUNTIME:
                return "fixed by updating the JDK the server runs on";
            default:
                return "";
        }
    }
}
