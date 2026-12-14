/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.tools.cpe;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Edits the text of a mapping document, so that its comments and its order are kept.
 */
final class MappingText {

    private static final String SECTION = "toCheck:";
    private static final Pattern KEY = Pattern.compile("^\\s+\"([^\"]+)\":");
    private static final Pattern ENTRY = Pattern.compile("^(\\s+\"[^\"]+\":\\s+)([\"'])(.+)\\2(\\s*)$");

    private MappingText() {
    }

    /**
     * Replaces the product of the entries of the {@code mappings} section that use it, keeping a target software.
     *
     * @param text the document
     * @param product the {@code vendor:product} to replace
     * @param replacement the {@code vendor:product} to use
     * @return the document, and how many entries changed
     */
    static Result replaceProduct(final String text, final String product, final String replacement) {
        final StringBuilder out = new StringBuilder(text.length());
        int changed = 0;
        boolean inMappings = false;
        for (String line : text.split("\n", -1)) {
            if (!line.isEmpty() && !line.startsWith(" ") && !line.startsWith("#")) {
                inMappings = line.equals("mappings:");
            }
            final Matcher entry = ENTRY.matcher(line);
            String result = line;
            if (inMappings && entry.matches()) {
                final String value = entry.group(3);
                if (value.equals(product) || value.startsWith(product + ":")) {
                    final String updated = replacement + value.substring(product.length());
                    final String quote = updated.contains("\\") ? "'" : "\"";
                    result = entry.group(1) + quote + updated + quote + entry.group(4);
                    changed++;
                }
            }
            out.append(result).append('\n');
        }
        out.setLength(out.length() - 1);
        return new Result(out.toString(), changed);
    }

    record Result(String text, int changed) {
    }

    /**
     * Adds rows to the {@code toCheck} section, each in its sorted place (by groupId, then artifactId), the section is
     * created at the end of the document if there is none. An artifact that is already in the section is not added
     * again.
     *
     * @param text the document
     * @param rows the artifacts, {@code groupId:artifactId} to the text of the row, the candidate products
     * @return the document, and how many rows were added
     */
    static Result addToCheck(final String text, final Map<String, String> rows) {
        if (rows.isEmpty()) {
            return new Result(text, 0);
        }
        final List<String> lines = new ArrayList<>(List.of(text.split("\n", -1)));
        final boolean endsWithNewline = lines.get(lines.size() - 1).isEmpty();
        if (endsWithNewline) {
            lines.remove(lines.size() - 1);
        }
        int header = lines.indexOf(SECTION);
        if (header < 0) {
            lines.add(SECTION);
            header = lines.size() - 1;
        }
        int end = header + 1;
        while (end < lines.size() && (lines.get(end).startsWith(" ") || lines.get(end).isBlank())) {
            end++;
        }
        // The blank lines that separate the section from the next one stay after the section.
        while (end > header + 1 && lines.get(end - 1).isBlank()) {
            end--;
        }
        final List<String> section = new ArrayList<>(lines.subList(header + 1, end));
        int added = 0;
        for (Map.Entry<String, String> row : new TreeMap<>(rows).entrySet()) {
            final String quote = row.getValue().contains("\\") ? "'" : "\"";
            final String line = "  \"" + row.getKey() + "\": " + quote + row.getValue() + quote;
            if (section.stream().anyMatch(existing -> keyOf(existing).equals(row.getKey()))) {
                continue;
            }
            int index = section.size();
            for (int i = 0; i < section.size(); i++) {
                if (COMPARATOR.compare(row.getKey(), keyOf(section.get(i))) < 0) {
                    index = i;
                    break;
                }
            }
            section.add(index, line);
            added++;
        }
        final List<String> result = new ArrayList<>(lines.subList(0, header + 1));
        result.addAll(section);
        result.addAll(lines.subList(end, lines.size()));
        return new Result(String.join("\n", result) + (endsWithNewline ? "\n" : ""), added);
    }

    /** The order of the mapping: by groupId, then by artifactId. */
    static final Comparator<String> COMPARATOR = Comparator
            .comparing((String key) -> key.substring(0, key.indexOf(':')))
            .thenComparing(key -> key.substring(key.indexOf(':') + 1));

    private static String keyOf(final String line) {
        final Matcher entry = KEY.matcher(line);
        return entry.find() ? entry.group(1) : "";
    }
}
