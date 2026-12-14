/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.http;

import java.net.URI;
import java.util.Map;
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
     * @param headers additional request headers, e.g. an API key
     * @return the JSON document, empty if the resource does not exist (HTTP 404)
     * @throws LookupException if the request failed
     */
    default Optional<JsonNode> get(final URI uri, final Map<String, String> headers) {
        return get(uri);
    }

    /**
     * @param uri the resource, must be an HTTPS URI
     * @return the body of the resource as text, empty if the resource does not exist (HTTP 404)
     * @throws LookupException if the request failed, or if the client cannot fetch text documents
     */
    default Optional<String> getText(final URI uri) {
        throw new LookupException("Text documents are not supported by " + getClass().getName());
    }

    /**
     * Requests a resource without following its redirection.
     *
     * @param uri the resource, must be an HTTPS URI
     * @return the {@code Location} of the redirection, empty if the resource is not a redirection
     * @throws LookupException if the request failed, or if the client cannot do it
     */
    default Optional<String> redirectLocation(final URI uri) {
        throw new LookupException("Redirections are not supported by " + getClass().getName());
    }

    /**
     * @param uri the resource, must be an HTTPS URI
     * @param body the JSON request body
     * @return the JSON response document
     * @throws LookupException if the request failed
     */
    JsonNode post(URI uri, JsonNode body);
}
