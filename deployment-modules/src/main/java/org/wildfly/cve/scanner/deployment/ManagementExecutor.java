/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.deployment;

import org.jboss.dmr.ModelNode;

/**
 * Executes the operations of the management model of a server.
 */
@FunctionalInterface
public interface ManagementExecutor {

    /**
     * @param operation the operation
     * @return the response of the server, whose {@code outcome} can be a failure
     * @throws ManagementException if the server cannot be reached
     */
    ModelNode execute(ModelNode operation);
}
