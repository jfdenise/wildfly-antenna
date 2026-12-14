/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.tools.cpe;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.wildfly.cve.scanner.LookupException;
import org.wildfly.cve.scanner.nvd.CpeMappings;
import picocli.CommandLine;

class MainTest {

    private static final String MAPPING = """
            # kept
            mappings:
              "org.apache.activemq:artemis-server": "apache:activemq_artemis"
              "com.fasterxml.jackson.core:jackson-core": "fasterxml:jackson-core"
            notMapped:
              "org.decided:lib": "no NVD product"
            """;

    private static String sbom(final String... artifacts) {
        final StringBuilder components = new StringBuilder();
        for (String artifact : artifacts) {
            final String[] parts = artifact.split(":");
            components.append(components.length() == 0 ? "" : ",").append("{\"type\":\"library\",\"bom-ref\":\"")
                    .append(artifact).append("\",\"group\":\"").append(parts[0]).append("\",\"name\":\"")
                    .append(parts[1]).append("\",\"version\":\"1.0\",\"purl\":\"pkg:maven/").append(parts[0])
                    .append('/').append(parts[1]).append("@1.0\"}");
        }
        return "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"version\":1,\"components\":[" + components
                + "]}";
    }

    private static final String KNOWN = sbom("org.apache.activemq:artemis-server",
            "com.fasterxml.jackson.core:jackson-core", "org.decided:lib");

    @TempDir
    Path dir;

    private record Run(int status, String out, String err) {
    }

    private Run run(final CpeDictionary dictionary, final String... args) {
        final var out = new ByteArrayOutputStream();
        final var err = new ByteArrayOutputStream();
        final var main = new Main().with(dictionary, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        final int status = new CommandLine(main).execute(args);
        return new Run(status, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    private Path write(final String name, final String content) throws IOException {
        return Files.writeString(dir.resolve(name), content);
    }

    private static CpeDictionary current() {
        return product -> CpeDictionary.Entry.of(CpeDictionary.Status.CURRENT);
    }

    private static CpeDictionary deprecated() {
        final Map<String, CpeDictionary.Entry> answers = Map.of("apache:activemq_artemis",
                new CpeDictionary.Entry(CpeDictionary.Status.DEPRECATED, "apache:artemis", ""));
        return product -> answers.getOrDefault(product, CpeDictionary.Entry.of(CpeDictionary.Status.CURRENT));
    }

    private static CpeDictionary searching(final Map<String, List<String>> searches) {
        return new CpeDictionary() {
            @Override
            public Entry lookUp(final String product) {
                return Entry.of(Status.CURRENT);
            }

            @Override
            public List<String> search(final String keywords) {
                if (keywords.equals("boom")) {
                    throw new LookupException("NVD is down");
                }
                return searches.getOrDefault(keywords, List.of());
            }
        };
    }

    private static List<String> keys(final String text, final String section) {
        final var lines = text.lines().toList();
        final int start = lines.indexOf(section + ":");
        if (start < 0) {
            return List.of();
        }
        return lines.subList(start + 1, lines.size()).stream().takeWhile(line -> line.startsWith(" "))
                .map(line -> line.substring(3, line.indexOf('"', 3))).toList();
    }

    @Test
    void aMappingThatIsUpToDateExitsWithZero() throws IOException {
        final var run = run(current(), write("sbom.json", KNOWN).toString(), "--mapping",
                write("m.yaml", MAPPING).toString());
        assertThat(run.status()).isZero();
        assertThat(run.out()).contains("SBOM: 3 components, 2 mapped, 1 not mapped on purpose, 0 to check, 0 new")
                .contains("Checked 2 products").contains("The mapping is up to date");
    }

    @Test
    void aDeprecatedProductIsReportedAndTheFileIsLeftAloneWithoutUpdate() throws IOException {
        final Path mapping = write("m.yaml", MAPPING);
        final var run = run(deprecated(), write("sbom.json", KNOWN).toString(), "--mapping", mapping.toString());
        assertThat(run.status()).isEqualTo(1);
        assertThat(run.out()).contains("DEPRECATED  apache:activemq_artemis -> apache:artemis");
        assertThat(Files.readString(mapping)).isEqualTo(MAPPING);
    }

    @Test
    void updateReplacesTheProductAndKeepsTheRest() throws IOException {
        final Path mapping = write("m.yaml", MAPPING);
        final var run = run(deprecated(), write("sbom.json", KNOWN).toString(), "--mapping", mapping.toString(),
                "--update");
        assertThat(run.status()).isZero();
        assertThat(run.out()).contains("1 entries replaced, 0 artifacts added");
        assertThat(Files.readString(mapping)).isEqualTo(
                MAPPING.replace("\"apache:activemq_artemis\"", "\"apache:artemis\""));
    }

    @Test
    void updateNeedsAMappingFile() throws IOException {
        final var run = run(deprecated(), write("sbom.json", KNOWN).toString(), "--update");
        assertThat(run.status()).isEqualTo(2);
        assertThat(run.err()).contains("--update needs --mapping");
    }

    @Test
    void anUnknownProductLeavesTheFileAloneAndExitsWithOne() throws IOException {
        final Path mapping = write("m.yaml", MAPPING);
        final var run = run(product -> CpeDictionary.Entry.of(CpeDictionary.Status.UNKNOWN),
                write("sbom.json", KNOWN).toString(), "--mapping", mapping.toString(), "--update");
        assertThat(run.status()).isEqualTo(1);
        assertThat(run.out()).contains("UNKNOWN     fasterxml:jackson-core is not in the NVD CPE dictionary");
        assertThat(Files.readString(mapping)).isEqualTo(MAPPING);
    }

    @Test
    void aNewArtifactIsReportedWithItsCandidatesAndTheFileIsLeftAloneWithoutUpdate() throws IOException {
        final Path mapping = write("m.yaml", MAPPING);
        final var run = run(searching(Map.of("opencsv", List.of("opencsv:opencsv", "other:opencsv"))),
                write("sbom.json", sbom("com.opencsv:opencsv", "org.decided:lib")).toString(), "--mapping",
                mapping.toString());
        assertThat(run.status()).isEqualTo(1);
        assertThat(run.out()).contains("NEW         com.opencsv:opencsv 1.0  candidates: opencsv:opencsv, other:opencsv")
                .contains("Run with --update --mapping FILE").doesNotContain("Check the following artifacts");
        assertThat(Files.readString(mapping)).isEqualTo(MAPPING);
    }

    @Test
    void updateAddsTheNewArtifactsToToCheckNeverToMappingsAndTellsWhichOnesToCheck() throws IOException {
        final Path mapping = write("m.yaml", MAPPING);
        final var run = run(searching(Map.of("opencsv", List.of("opencsv:opencsv"))),
                write("sbom.json", sbom("org.zzz:last", "com.opencsv:opencsv", "org.decided:lib")).toString(),
                "--mapping", mapping.toString(), "--update");
        final String after = Files.readString(mapping);
        assertThat(run.status()).isEqualTo(1);
        assertThat(keys(after, "toCheck")).containsExactly("com.opencsv:opencsv", "org.zzz:last");
        assertThat(after).contains("\"com.opencsv:opencsv\": \"opencsv:opencsv\"")
                .contains("\"org.zzz:last\": \"no candidate found\"");
        assertThat(keys(after, "mappings")).containsExactly("org.apache.activemq:artemis-server",
                "com.fasterxml.jackson.core:jackson-core");
        assertThat(after).startsWith("# kept\nmappings:");
        assertThat(CpeMappings.parse(after, "test").toCheck()).containsOnlyKeys("com.opencsv:opencsv",
                "org.zzz:last");
        assertThat(run.out()).contains("2 artifacts added to toCheck").contains(
                "Check the following artifacts in the updated mapping, section toCheck: com.opencsv:opencsv, org.zzz:last");
    }

    @Test
    void anArtifactAlreadyToCheckIsKeptAndKeepsBeingAskedFor() throws IOException {
        final Path mapping = write("m.yaml", MAPPING + "toCheck:\n  \"com.opencsv:opencsv\": \"opencsv:opencsv\"\n");
        final var run = run(searching(Map.of()), write("sbom.json", sbom("com.opencsv:opencsv")).toString(),
                "--mapping", mapping.toString(), "--update");
        assertThat(run.status()).isEqualTo(1);
        assertThat(run.out()).contains("TO CHECK    com.opencsv:opencsv 1.0  opencsv:opencsv").contains(
                "Check the following artifacts in the updated mapping, section toCheck: com.opencsv:opencsv");
        assertThat(keys(Files.readString(mapping), "toCheck")).containsExactly("com.opencsv:opencsv");
    }

    @Test
    void aFailedSearchIsReportedAndTheArtifactIsNotAdded() throws IOException {
        final Path mapping = write("m.yaml", MAPPING);
        final var run = run(searching(Map.of()), write("sbom.json", sbom("org.x:boom")).toString(), "--mapping",
                mapping.toString(), "--update");
        assertThat(run.out()).contains("candidates not searched: NVD is down");
        assertThat(Files.readString(mapping)).isEqualTo(MAPPING);
    }

    @Test
    void noSearchListsTheNewArtifactsWithoutAskingTheDictionary() throws IOException {
        final var run = run(searching(Map.of("opencsv", List.of("opencsv:opencsv"))),
                write("sbom.json", sbom("com.opencsv:opencsv")).toString(), "--mapping",
                write("m.yaml", MAPPING).toString(), "--no-search");
        assertThat(run.status()).isEqualTo(1);
        assertThat(run.out()).contains("NEW         com.opencsv:opencsv 1.0").doesNotContain("candidates");
    }

    @Test
    void updateKeepsTheBundledMappingSorted() throws IOException {
        final Path mapping = dir.resolve("bundled.yaml");
        try (var in = CpeMappings.class.getResourceAsStream(CpeMappings.BUNDLED)) {
            Files.write(mapping, in.readAllBytes());
        }
        final String before = Files.readString(mapping);
        final var run = run(product -> product.equals("redhat:undertow")
                ? new CpeDictionary.Entry(CpeDictionary.Status.DEPRECATED, "zzz:undertow", "")
                : CpeDictionary.Entry.of(CpeDictionary.Status.CURRENT),
                write("sbom.json", sbom("io.undertow:undertow-core")).toString(), "--mapping", mapping.toString(),
                "--update", "--all", "--no-search");
        assertThat(run.status()).isZero();
        final String after = Files.readString(mapping);
        assertThat(after).isNotEqualTo(before).contains("\"zzz:undertow\"").doesNotContain("\"redhat:undertow\"");
        assertThat(keys(after, "mappings")).isEqualTo(keys(before, "mappings")).isSortedAccordingTo(
                MappingText.COMPARATOR);
    }

    @Test
    void theBundledMappingIsCheckedWhenNoFileIsGiven() throws IOException {
        final var run = run(current(), write("sbom.json", sbom("com.fasterxml.jackson.core:jackson-core")).toString());
        assertThat(run.status()).isZero();
        assertThat(run.out()).contains("1 components, 1 mapped");
    }
}
