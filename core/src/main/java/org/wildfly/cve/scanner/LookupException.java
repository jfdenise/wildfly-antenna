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

    private final int statusCode;

    public LookupException(final String message) {
        this(message, 0);
    }

    /**
     * @param message the message
     * @param statusCode the HTTP status code of the response, or {@code 0} if there is none
     */
    public LookupException(final String message, final int statusCode) {
        super(message);
        this.statusCode = statusCode;
    }

    public LookupException(final String message, final Throwable cause) {
        super(message, cause);
        this.statusCode = 0;
    }

    /**
     * @return the HTTP status code of the response, or {@code 0} if there is none
     */
    public int statusCode() {
        return statusCode;
    }

    /**
     * Red Hat answers {@code 403} (and standard servers {@code 429}) to the clients sending too many requests.
     *
     * @return {@code true} if the request was refused because of the request rate
     */
    public boolean isThrottled() {
        return statusCode == 403 || statusCode == 429;
    }
}
