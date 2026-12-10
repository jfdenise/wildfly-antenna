/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner;

/**
 * A lookup against a vulnerability data source failed (network error, unexpected HTTP status or unreadable
 * response). A resource that does not exist is not a failure, it is reported as an empty result.
 */
public class LookupException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public LookupException(final String message) {
        super(message);
    }

    public LookupException(final String message, final Throwable cause) {
        super(message, cause);
    }
}
