/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.tools.cpe;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.http.JsonHttpClient;

class NvdCpeDictionaryTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static JsonNode json(final String text) {
        try {
            return MAPPER.readTree(text);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static final class Http implements JsonHttpClient {
        final List<URI> uris = new ArrayList<>();
        final List<Map<String, String>> headers = new ArrayList<>();
        private final JsonNode answer;

        Http(final JsonNode answer) {
            this.answer = answer;
        }

        @Override
        public Optional<JsonNode> get(final URI uri) {
            return get(uri, Map.of());
        }

        @Override
        public Optional<JsonNode> get(final URI uri, final Map<String, String> requestHeaders) {
            uris.add(uri);
            headers.add(requestHeaders);
            if (answer == null) {
                throw new LookupException("boom");
            }
            return Optional.of(answer);
        }

        @Override
        public JsonNode post(final URI uri, final JsonNode body) {
            throw new UnsupportedOperationException();
        }
    }

    @Test
    void aProductWithACurrentCpeIsCurrent() {
        final var http = new Http(json("{\"products\":[{\"cpe\":{\"deprecated\":true}},{\"cpe\":{\"deprecated\":false}}]}"));
        assertThat(new NvdCpeDictionary(http, null, 0).lookUp("apache:artemis").status())
                .isEqualTo(CpeDictionary.Status.CURRENT);
    }

    @Test
    void aProductWithOnlyDeprecatedCpesNamesItsReplacement() {
        final var http = new Http(json("""
                {"products":[
                 {"cpe":{"deprecated":true,"deprecatedBy":[{"cpeName":"cpe:2.3:a:apache:artemis:1.1.0:*:*:*:*:*:*:*"}]}},
                 {"cpe":{"deprecated":true,"deprecatedBy":[{"cpeName":"cpe:2.3:a:apache:artemis:2.0.0:*:*:*:*:*:*:*"}]}}]}"""));
        final var entry = new NvdCpeDictionary(http, null, 0).lookUp("apache:activemq_artemis");
        assertThat(entry.status()).isEqualTo(CpeDictionary.Status.DEPRECATED);
        assertThat(entry.replacement()).isEqualTo("apache:artemis");
    }

    @Test
    void aDeprecatedProductWithoutAReplacementHasNone() {
        final var http = new Http(json("{\"products\":[{\"cpe\":{\"deprecated\":true}}]}"));
        final var entry = new NvdCpeDictionary(http, null, 0).lookUp("a:b");
        assertThat(entry.status()).isEqualTo(CpeDictionary.Status.DEPRECATED);
        assertThat(entry.replacement()).isEmpty();
    }

    @Test
    void aProductWithoutCpeIsUnknown() {
        assertThat(new NvdCpeDictionary(new Http(json("{\"totalResults\":0,\"products\":[]}")), null, 0).lookUp("a:b")
                .status()).isEqualTo(CpeDictionary.Status.UNKNOWN);
    }

    @Test
    void aSearchKeepsTheCurrentProductsOnlyAndSendsTheWordsSeparatedBySpaces() {
        final var http = new Http(json("""
                {"products":[
                 {"cpe":{"deprecated":false,"cpeName":"cpe:2.3:a:apache:commons_io:1.0:*:*:*:*:*:*:*"}},
                 {"cpe":{"deprecated":false,"cpeName":"cpe:2.3:a:apache:commons_io:2.0:*:*:*:*:*:*:*"}},
                 {"cpe":{"deprecated":true,"cpeName":"cpe:2.3:a:old:commons_io:2.0:*:*:*:*:*:*:*"}}]}"""));
        assertThat(new NvdCpeDictionary(http, null, 0).search("commons io")).containsExactly("apache:commons_io");
        assertThat(http.uris.get(0).toString()).contains("cpes/2.0").contains("keywordSearch=commons%20io");
    }

    @Test
    void aSearchThatFailsThrows() {
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> new NvdCpeDictionary(new Http(null), null, 0)
                .search("x")).isInstanceOf(LookupException.class);
    }

    @Test
    void aFailureIsReportedNotThrown() {
        final var entry = new NvdCpeDictionary(new Http(null), null, 0).lookUp("a:b");
        assertThat(entry.status()).isEqualTo(CpeDictionary.Status.FAILED);
        assertThat(entry.message()).isEqualTo("boom");
    }

    @Test
    void theRequestAsksForTheProductAndSendsTheKey() {
        final var http = new Http(json("{\"products\":[]}"));
        new NvdCpeDictionary(http, " secret ", 0).lookUp("connect2id:nimbus_jose\\+jwt");
        assertThat(http.uris.get(0).toString()).contains("cpes/2.0").contains(
                "cpeMatchString=cpe:2.3:a:connect2id:nimbus_jose%5C%2Bjwt:*:*:*:*:*:*:*:*");
        assertThat(http.headers.get(0)).containsEntry("apiKey", "secret");
        new NvdCpeDictionary(http, null, 0).lookUp("a:b");
        assertThat(http.headers.get(1)).isEmpty();
    }
}
