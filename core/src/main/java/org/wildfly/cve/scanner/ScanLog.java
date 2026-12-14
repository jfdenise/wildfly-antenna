/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner;

/**
 * Receives the progress and the problems reported while scanning. Lets an embedding tool, such as a Maven plugin,
 * route messages to its own logging.
 */
public interface ScanLog {

    /** A log that discards everything. */
    ScanLog NONE = new ScanLog() {
        @Override
        public void info(final String message) {
        }

        @Override
        public void warn(final String message) {
        }

        @Override
        public void debug(final String message) {
        }
    };

    void info(String message);

    /**
     * Reports the progress of a long operation, such as populating the cache of the services answers. Unlike
     * {@link #info(String)}, it is meant to be displayed even when the log is not verbose.
     *
     * @param message the message
     */
    default void progress(final String message) {
        info(message);
    }

    /**
     * Reports a lookup that failed. The scan result may be incomplete.
     *
     * @param message the message
     */
    void warn(String message);

    /**
     * Reports a mistake of the user that leaves something unscanned, such as a JVM version that does not exist. A log
     * can make it stand out, by default it is a warning.
     *
     * @param message the message
     */
    default void invalid(final String message) {
        warn(message);
    }

    void debug(String message);
}
