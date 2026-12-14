/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.jvm;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.cache.CacheAges;
import org.wildfly.cve.scanner.cache.DiskResponseCache;
import org.wildfly.cve.scanner.http.JsonHttpClient;

class AdoptiumReleasesTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String RELEASES = """
            {"versions": [
              {"build": 2, "major": 21, "minor": 0, "openjdk_version": "21.0.13.1+2-LTS", "patch": 1, "security": 13,
               "semver": "21.0.13+100000002.0.LTS"},
              {"build": 9, "major": 21, "minor": 0, "openjdk_version": "21.0.13+9-LTS", "security": 13,
               "semver": "21.0.13+9.0.LTS"},
              {"build": 35, "major": 21, "minor": 0, "openjdk_version": "21+35-LTS", "semver": "21.0.0+35.0.LTS"}
            ]}
            """;

    @TempDir
    Path dir;

    private final List<String> warnings = new ArrayList<>();
    private final ScanLog log = new ScanLog() {
        @Override
        public void info(final String message) {
        }

        @Override
        public void warn(final String message) {
            warnings.add(message);
        }

        @Override
        public void debug(final String message) {
        }
    };

    private final class Adoptium implements JsonHttpClient {
        final List<String> requested = new ArrayList<>();
        String releases = RELEASES;
        boolean failing;

        @Override
        public Optional<JsonNode> get(final URI uri) {
            requested.add(uri.toString());
            if (failing) {
                throw new LookupException("HTTP 500 from " + uri);
            }
            try {
                return releases == null ? Optional.empty() : Optional.of(MAPPER.readTree(releases));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        @Override
        public JsonNode post(final URI uri, final JsonNode body) {
            throw new UnsupportedOperationException();
        }
    }

    private final Adoptium adoptium = new Adoptium();

    private AdoptiumReleases releases() {
        return new AdoptiumReleases(adoptium, new DiskResponseCache(dir), log, Duration.ofHours(24));
    }

    private static JvmVersion version(final String value) {
        return JvmVersion.parse(value).orElseThrow();
    }

    private static AdoptiumReleases.Release release(final String value, final Integer build) {
        return new AdoptiumReleases.Release(version(value), build);
    }

    @Test
    void theReleasesAreTheOpenJdkVersionsWithTheirBuild() {
        assertThat(releases().releases(21)).containsExactlyInAnyOrder(release("21.0.13.1", 2),
                release("21.0.13", 9), release("21", 35));
        assertThat(adoptium.requested).singleElement().asString()
                .contains("api.adoptium.net/v3/info/release_versions").contains("release_type=ga")
                .endsWith("version=%5B21,22)");
    }

    @Test
    void anExtraSegmentMakesAnotherVersion() {
        final var releases = releases().releases(21);

        assertThat(AdoptiumReleases.contains(releases, version("21.0.13.1"), null)).isTrue();
        assertThat(AdoptiumReleases.contains(releases, version("21.0.13.2"), null)).isFalse();
        assertThat(AdoptiumReleases.contains(releases, version("21.0.12"), null)).isFalse();
    }

    @Test
    void aBuildMustBeTheOneOfTheVersion() {
        final var releases = releases().releases(21);

        assertThat(AdoptiumReleases.contains(releases, version("21.0.13.1"), 2)).isTrue();
        assertThat(AdoptiumReleases.contains(releases, version("21.0.13.1"), 100)).isFalse();
        // The build of another version does not count
        assertThat(AdoptiumReleases.contains(releases, version("21.0.13.1"), 9)).isFalse();
        assertThat(AdoptiumReleases.contains(releases, version("21"), 35)).isTrue();
    }

    @Test
    void aReleaseAdoptiumDoesNotKnowHasNoVersion() {
        adoptium.releases = null;

        assertThat(releases().releases(99)).isEmpty();
    }

    @Test
    void theListIsCachedAndNotAskedAgain() {
        releases().releases(21);
        releases().releases(21);

        assertThat(adoptium.requested).hasSize(1);
    }

    @Test
    void anExpiredListIsAskedAgain() throws java.io.IOException {
        releases().releases(21);
        CacheAges.age(dir, Duration.ofDays(2));
        releases().releases(21);

        assertThat(adoptium.requested).hasSize(2);
    }

    @Test
    void theLastCopyIsUsedWhenAdoptiumCannotBeReached() throws java.io.IOException {
        releases().releases(21);
        CacheAges.age(dir, Duration.ofDays(2));
        adoptium.failing = true;

        assertThat(releases().releases(21)).contains(release("21.0.13", 9));
        assertThat(warnings).singleElement().asString().contains("using the last copy");
    }

    @Test
    void anUnreachableAdoptiumWithNoCopyFails() {
        adoptium.failing = true;

        assertThatThrownBy(() -> releases().releases(21)).isInstanceOf(LookupException.class);
    }
}
