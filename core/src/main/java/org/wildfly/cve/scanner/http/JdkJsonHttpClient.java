/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.http;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.zip.GZIPInputStream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.wildfly.cve.scanner.LookupException;

/**
 * {@link JsonHttpClient} based on the JDK HTTP client.
 * <p>
 * Only HTTPS is accepted and the certificates are validated against the default trust store. Requests are retried a
 * few times on server errors and I/O errors. When the server throttles the client ({@code 429}, or {@code 403} that
 * Red Hat returns when it gets too many requests) the request is retried more times, waiting for the delay of the
 * {@code Retry-After} header or else with an exponential backoff.
 * <p>
 * Responses are requested gzip compressed and decompressed here: the JDK client does not do it, and some documents (the
 * Red Hat VEX documents of OpenJDK, 1.5 MB) are 25 times smaller compressed.
 */
public final class JdkJsonHttpClient implements JsonHttpClient {

    /** The body as text, decompressed when the server answers with a gzip {@code Content-Encoding}. */
    static final HttpResponse.BodyHandler<String> TEXT = info -> {
        final String encoding = info.headers().firstValue("Content-Encoding").orElse("");
        if (!encoding.equalsIgnoreCase("gzip") && !encoding.equalsIgnoreCase("x-gzip")) {
            return HttpResponse.BodyHandlers.ofString().apply(info);
        }
        return HttpResponse.BodySubscribers.mapping(HttpResponse.BodySubscribers.ofByteArray(), compressed -> {
            try (GZIPInputStream in = new GZIPInputStream(new ByteArrayInputStream(compressed))) {
                return new String(in.readAllBytes(), StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
    };

    private static final int MAX_ATTEMPTS = 3;
    private static final long RETRY_DELAY_MILLIS = 500;
    private static final int MAX_THROTTLED_ATTEMPTS = 5;
    private static final long THROTTLED_DELAY_MILLIS = 1000;
    private static final long MAX_RETRY_AFTER_MILLIS = 30_000;

    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient client;
    private final HttpClient noRedirectClient;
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
        this.noRedirectClient = HttpClient.newBuilder()
                .connectTimeout(timeout)
                .followRedirects(HttpClient.Redirect.NEVER)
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
    public Optional<String> redirectLocation(final URI uri) {
        final HttpResponse<String> response = send(noRedirectClient, builder(uri).GET().build(), true);
        final int status = response.statusCode();
        if (status >= 300 && status < 400) {
            return response.headers().firstValue("Location");
        }
        return Optional.empty();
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
                .header("Accept-Encoding", "gzip")
                .header("User-Agent", userAgent);
    }

    private HttpResponse<String> send(final HttpRequest request) {
        return send(client, request, false);
    }

    private HttpResponse<String> send(final HttpClient client, final HttpRequest request,
            final boolean acceptRedirect) {
        LookupException failure = null;
        long delay = 0;
        int maxAttempts = MAX_ATTEMPTS;
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            try {
                final HttpResponse<String> response = client.send(request, TEXT);
                final int status = response.statusCode();
                if (status == 404 || (status >= 200 && status < 300) || (acceptRedirect && status >= 300 && status < 400)) {
                    return response;
                }
                failure = new LookupException("HTTP " + status + " from " + request.uri(), status);
                if (failure.isThrottled()) {
                    maxAttempts = MAX_THROTTLED_ATTEMPTS;
                    delay = retryAfter(response).orElse(THROTTLED_DELAY_MILLIS << (attempt - 1));
                } else if (status < 500) {
                    throw failure;
                } else {
                    delay = RETRY_DELAY_MILLIS * attempt;
                }
            } catch (IOException e) {
                failure = new LookupException("Request to " + request.uri() + " failed: " + e.getMessage(), e);
                delay = RETRY_DELAY_MILLIS * attempt;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new LookupException("Interrupted while requesting " + request.uri(), e);
            }
            if (attempt < maxAttempts) {
                pause(delay);
            }
        }
        throw failure;
    }

    /** The delay of a {@code Retry-After} header given in seconds, limited to a reasonable value. */
    private static Optional<Long> retryAfter(final HttpResponse<String> response) {
        return response.headers().firstValue("Retry-After").map(value -> {
            try {
                return Math.min(Long.parseLong(value.trim()) * 1000, MAX_RETRY_AFTER_MILLIS);
            } catch (NumberFormatException e) {
                return null;
            }
        }).filter(millis -> millis >= 0);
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
