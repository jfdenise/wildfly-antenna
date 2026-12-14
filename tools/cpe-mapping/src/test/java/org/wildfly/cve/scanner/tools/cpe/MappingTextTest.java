/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.tools.cpe;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;

import org.junit.jupiter.api.Test;

class MappingTextTest {

    private static final String TEXT = """
            # a comment that mentions apache:activemq_artemis stays as it is
            mappings:
              "org.apache.activemq:artemis-core-client": "apache:activemq_artemis"
              "org.apache.activemq:artemis-server": 'apache:activemq_artemis'
              "io.grpc:grpc-api": "apache:activemq_artemis:java"
              "org.apache.activemq:other": "apache:activemq_artemis_other"
              "com.fasterxml.jackson.core:jackson-core": "fasterxml:jackson-core"
            """;

    @Test
    void theProductOfEveryEntryThatUsesItIsReplaced() {
        final var result = MappingText.replaceProduct(TEXT, "apache:activemq_artemis", "apache:artemis");
        assertThat(result.changed()).isEqualTo(3);
        assertThat(result.text()).contains("\"org.apache.activemq:artemis-core-client\": \"apache:artemis\"",
                "\"org.apache.activemq:artemis-server\": \"apache:artemis\"",
                "\"io.grpc:grpc-api\": \"apache:artemis:java\"");
    }

    @Test
    void commentsOtherProductsAndTheEndOfTheDocumentAreKept() {
        final var result = MappingText.replaceProduct(TEXT, "apache:activemq_artemis", "apache:artemis");
        assertThat(result.text()).startsWith("# a comment that mentions apache:activemq_artemis stays as it is\n")
                .contains("\"apache:activemq_artemis_other\"", "\"fasterxml:jackson-core\"").endsWith("\n");
    }

    @Test
    void aProductNobodyUsesChangesNothing() {
        final var result = MappingText.replaceProduct(TEXT, "x:y", "z:w");
        assertThat(result.changed()).isZero();
        assertThat(result.text()).isEqualTo(TEXT);
    }

    @Test
    void entriesAreNeverAddedOrMovedWhateverTheReplacementSortsAs() {
        final String text = """
                mappings:
                  "a.group:first": "old:p"
                  "b.group:second": "keep:me"
                  "c.group:third": "old:p"
                  "d.group:fourth": "other:q"
                """;
        // "zzz:last" sorts after everything and "aaa:first" before everything: the entries stay where they are
        for (String replacement : new String[] { "zzz:last", "aaa:first" }) {
            final var result = MappingText.replaceProduct(text, "old:p", replacement);
            assertThat(result.text().lines().filter(line -> line.startsWith("  \""))
                    .map(line -> line.substring(3, line.indexOf('"', 3))).toList()).containsExactly("a.group:first",
                            "b.group:second", "c.group:third", "d.group:fourth");
            assertThat(result.text().lines().count()).isEqualTo(text.lines().count());
        }
    }

    @Test
    void replaceProductOnlyTouchesTheMappingsSection() {
        final String text = """
                mappings:
                  "g:a": "old:p"
                toCheck:
                  "g:b": "old:p"
                """;
        final var result = MappingText.replaceProduct(text, "old:p", "new:p");
        assertThat(result.changed()).isEqualTo(1);
        assertThat(result.text()).contains("\"g:a\": \"new:p\"").contains("\"g:b\": \"old:p\"");
    }

    @Test
    void toCheckRowsAreInsertedInSortedPlaceAndTheSectionIsCreatedAtTheEnd() {
        final var created = MappingText.addToCheck("# c\nmappings:\n  \"g:a\": \"v:p\"\n",
                Map.of("z.group:z", "no candidate found", "a.group:a", "x:a"));
        assertThat(created.changed()).isEqualTo(2);
        assertThat(created.text()).isEqualTo("""
                # c
                mappings:
                  "g:a": "v:p"
                toCheck:
                  "a.group:a": "x:a"
                  "z.group:z": "no candidate found"
                """);
        final var inserted = MappingText.addToCheck(created.text(), Map.of("m.group:m", "y:m", "a.group:a", "again"));
        assertThat(inserted.changed()).isEqualTo(1);
        assertThat(inserted.text()).contains("  \"a.group:a\": \"x:a\"\n  \"m.group:m\": \"y:m\"\n  \"z.group:z\"");
    }

    @Test
    void toCheckRowsStayInTheirSectionWhenAnotherSectionFollows() {
        final var result = MappingText.addToCheck("""
                toCheck:
                  "b:b": "x:b"

                notMapped:
                  "c:c": "why"
                """, Map.of("a:a", "x:a", "d:d", "x:d"));
        assertThat(result.text()).isEqualTo("""
                toCheck:
                  "a:a": "x:a"
                  "b:b": "x:b"
                  "d:d": "x:d"
                
                notMapped:
                  "c:c": "why"
                """);
    }

    @Test
    void aCandidateWithAnEscapedPlusIsWrittenWithSingleQuotes() {
        final var result = MappingText.addToCheck("mappings:\n  \"g:a\": \"v:p\"\n",
                Map.of("g:b", "cryptopp:crypto\\+\\+, erlang:crypto"));
        assertThat(result.text()).contains("  \"g:b\": 'cryptopp:crypto\\+\\+, erlang:crypto'\n");
    }

    @Test
    void aPlusIsQuotedWithSingleQuotes() {
        final var result = MappingText.replaceProduct("mappings:\n  \"g:a\": \"old:p\"\n", "old:p",
                "connect2id:nimbus_jose\\+jwt");
        assertThat(result.text()).contains("\"g:a\": 'connect2id:nimbus_jose\\+jwt'");
    }
}
