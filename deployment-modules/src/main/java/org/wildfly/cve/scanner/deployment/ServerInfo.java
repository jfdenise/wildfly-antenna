/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.deployment;

/**
 * What the management model tells about the server that was asked.
 *
 * @param productName the {@code product-name} attribute, {@code null} if not defined
 * @param productVersion the {@code product-version} attribute, else {@code release-version}, {@code null} if neither is
 *        defined
 * @param serverState the {@code server-state} attribute ({@code running}, {@code starting}, ...)
 */
public record ServerInfo(String productName, String productVersion, String serverState) {
}
