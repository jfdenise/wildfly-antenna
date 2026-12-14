/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.http;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Flow;
import java.util.zip.GZIPOutputStream;

import org.junit.jupiter.api.Test;

class JdkJsonHttpClientTest {

    private static final String BODY = "{\"cve\": \"CVE-2026-1000\", \"text\": \"caf\u00e9\"}";

    private static HttpResponse.ResponseInfo info(final Map<String, List<String>> headers) {
        return new HttpResponse.ResponseInfo() {
            @Override
            public int statusCode() {
                return 200;
            }

            @Override
            public HttpHeaders headers() {
                return HttpHeaders.of(headers, (name, value) -> true);
            }

            @Override
            public HttpClient.Version version() {
                return HttpClient.Version.HTTP_1_1;
            }
        };
    }

    private static String read(final Map<String, List<String>> headers, final byte[] body) throws Exception {
        final HttpResponse.BodySubscriber<String> subscriber = JdkJsonHttpClient.TEXT.apply(info(headers));
        subscriber.onSubscribe(new Flow.Subscription() {
            @Override
            public void request(final long n) {
            }

            @Override
            public void cancel() {
            }
        });
        subscriber.onNext(List.of(ByteBuffer.wrap(body)));
        subscriber.onComplete();
        return subscriber.getBody().toCompletableFuture().get();
    }

    private static byte[] gzip(final String text) throws IOException {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(out)) {
            gzip.write(text.getBytes(StandardCharsets.UTF_8));
        }
        return out.toByteArray();
    }

    @Test
    void aGzipBodyIsDecompressed() throws Exception {
        assertThat(read(Map.of("Content-Encoding", List.of("gzip")), gzip(BODY))).isEqualTo(BODY);
        assertThat(read(Map.of("content-encoding", List.of("GZIP")), gzip(BODY))).isEqualTo(BODY);
    }

    @Test
    void aBodyWithoutEncodingIsReadAsIs() throws Exception {
        assertThat(read(Map.of(), BODY.getBytes(StandardCharsets.UTF_8))).isEqualTo(BODY);
    }
}
