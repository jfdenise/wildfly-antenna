/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.http;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.wildfly.cve.scanner.LookupException;

/**
 * {@link JsonHttpClient} based on the JDK HTTP client.
 * <p>
 * Only HTTPS is accepted and the certificates are validated against the default trust store. Requests are retried a
 * few times on throttling, server errors and I/O errors.
 */
public final class JdkJsonHttpClient implements JsonHttpClient {

    private static final int MAX_ATTEMPTS = 3;
    private static final long RETRY_DELAY_MILLIS = 500;

    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient client;
    private final Duration timeout;
    private final String userAgent;

    /**
     * @param timeout the connect and request timeout
     * @param userAgent the {@code User-Agent} header value
     */
    public JdkJsonHttpClient(final Duration timeout, final String userAgent) {
        this.timeout = Objects.requireNonNull(timeout, "timeout");
        this.userAgent = Objects.requireNonNull(userAgent, "userAgent");
        this.client = HttpClient.newBuilder()
                .connectTimeout(timeout)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
    }

    @Override
    public Optional<JsonNode> get(final URI uri) {
        return get(uri, Map.of());
    }

    @Override
    public Optional<JsonNode> get(final URI uri, final Map<String, String> headers) {
        final HttpRequest.Builder builder = builder(uri);
        headers.forEach(builder::header);
        final HttpRequest request = builder.GET().build();
        final HttpResponse<String> response = send(request);
        if (response.statusCode() == 404) {
            return Optional.empty();
        }
        return Optional.of(parse(uri, response));
    }

    @Override
    public Optional<String> getText(final URI uri) {
        final HttpResponse<String> response = send(builder(uri).GET().build());
        return response.statusCode() == 404 ? Optional.empty() : Optional.of(response.body());
    }

    @Override
    public JsonNode post(final URI uri, final JsonNode body) {
        final HttpRequest request = builder(uri)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
                .build();
        return parse(uri, send(request));
    }

    private HttpRequest.Builder builder(final URI uri) {
        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("Only HTTPS is supported: " + uri);
        }
        return HttpRequest.newBuilder(uri)
                .timeout(timeout)
                .header("Accept", "application/json")
                .header("User-Agent", userAgent);
    }

    private HttpResponse<String> send(final HttpRequest request) {
        LookupException failure = null;
        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            try {
                final HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
                final int status = response.statusCode();
                if (status == 404 || (status >= 200 && status < 300)) {
                    return response;
                }
                failure = new LookupException("HTTP " + status + " from " + request.uri());
                if (status != 429 && status < 500) {
                    throw failure;
                }
            } catch (IOException e) {
                failure = new LookupException("Request to " + request.uri() + " failed: " + e.getMessage(), e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new LookupException("Interrupted while requesting " + request.uri(), e);
            }
            if (attempt < MAX_ATTEMPTS) {
                pause(RETRY_DELAY_MILLIS * attempt);
            }
        }
        throw failure;
    }

    private JsonNode parse(final URI uri, final HttpResponse<String> response) {
        try {
            JsonNode node = mapper.readTree(response.body());
            // Some endpoints return the document as a JSON encoded string
            if (node != null && node.isTextual()) {
                node = mapper.readTree(node.asText());
            }
            if (node == null || node.isMissingNode()) {
                throw new LookupException("Empty response from " + uri);
            }
            return node;
        } catch (IOException e) {
            throw new LookupException("Invalid JSON from " + uri + ": " + e.getMessage(), e);
        }
    }

    private static void pause(final long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LookupException("Interrupted", e);
        }
    }
}
