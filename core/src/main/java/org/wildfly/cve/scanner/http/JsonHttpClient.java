/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.http;

import java.net.URI;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import org.wildfly.cve.scanner.LookupException;

/**
 * Minimal HTTP client exchanging JSON documents. Abstracted so that lookups can be tested offline.
 */
public interface JsonHttpClient {

    /**
     * @param uri the resource, must be an HTTPS URI
     * @return the JSON document, empty if the resource does not exist (HTTP 404)
     * @throws LookupException if the request failed
     */
    Optional<JsonNode> get(URI uri);

    /**
     * @param uri the resource, must be an HTTPS URI
     * @param body the JSON request body
     * @return the JSON response document
     * @throws LookupException if the request failed
     */
    JsonNode post(URI uri, JsonNode body);
}
