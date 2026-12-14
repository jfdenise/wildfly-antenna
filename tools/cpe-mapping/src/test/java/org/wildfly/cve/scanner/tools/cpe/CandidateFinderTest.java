/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.tools.cpe;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class CandidateFinderTest {

    private static final class Dictionary implements CpeDictionary {
        final List<String> asked = new ArrayList<>();
        private final Map<String, List<String>> searches;

        Dictionary(final Map<String, List<String>> searches) {
            this.searches = searches;
        }

        @Override
        public Entry lookUp(final String vendorProduct) {
            return Entry.of(Status.CURRENT);
        }

        @Override
        public List<String> search(final String keywords) {
            asked.add(keywords);
            return searches.getOrDefault(keywords, List.of());
        }
    }

    @Test
    void theWordsOfTheNameAreSeparatedBySpacesAndTheLastMeaningfulWordOfTheGroupIsAsked() {
        final var dictionary = new Dictionary(Map.of());
        CandidateFinder.find("org.apache.commons:commons-collections4", dictionary);
        assertThat(dictionary.asked).containsExactly("commons collections4", "commons");
    }

    @Test
    void onlyProductsThatLookLikeTheArtifactAreKeptTheOnesNamedLikeItFirst() {
        final var dictionary = new Dictionary(Map.of("commons collections4", List.of("x:commons_collections4_extra",
                "apache:commons_collections4", "acquia:commons", "unrelated:thing")));
        assertThat(CandidateFinder.find("org.apache.commons:commons-collections4", dictionary))
                .containsExactly("apache:commons_collections4", "acquia:commons", "x:commons_collections4_extra");
    }

    @Test
    void aProductNamedLikeTheProjectOfTheGroupIsKept() {
        final var dictionary = new Dictionary(Map.of("shibboleth", List.of("shibboleth_project:shibboleth")));
        assertThat(CandidateFinder.find("net.shibboleth:shib-support", dictionary)).containsExactly(
                "shibboleth_project:shibboleth");
    }

    @Test
    void shortProductNamesAreIgnoredAndTheListIsLimited() {
        final var many = new ArrayList<String>();
        for (int i = 0; i < 9; i++) {
            many.add("v" + i + ":mylib");
        }
        many.add("v:my");
        final var dictionary = new Dictionary(Map.of("mylib", many));
        final var found = CandidateFinder.find("org.x:mylib", dictionary);
        assertThat(found).hasSize(CandidateFinder.LIMIT).doesNotContain("v:my");
    }

    @Test
    void nothingFoundIsAnEmptyList() {
        assertThat(CandidateFinder.find("org.x:unknown-lib", new Dictionary(Map.of()))).isEmpty();
    }
}
