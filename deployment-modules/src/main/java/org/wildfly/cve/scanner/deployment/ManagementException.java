/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.deployment;

/**
 * The server cannot be reached, refuses the connection, is not a server that can be asked, or an operation failed.
 */
public class ManagementException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public ManagementException(final String message) {
        super(message);
    }

    public ManagementException(final String message, final Throwable cause) {
        super(message, cause);
    }
}
