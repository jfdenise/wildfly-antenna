/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.report;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.wildfly.cve.scanner.engine.ScanResult;
import org.wildfly.cve.scanner.model.AffectedComponent;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.model.Severity;
import org.wildfly.cve.scanner.model.SeverityRating;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;

/**
 * Renders the findings of a scan as a plain text table, one row per vulnerable component and vulnerability. A component
 * present several times in the SBOM is listed once.
 */
public final class FindingsTable {

    private static final String[] HEADERS = { "COMPONENT", "VERSION", "CVE", "SEVERITY", "FIXED IN", "ANALYSIS" };
    private static final String NONE = "-";
    private static final String ELLIPSIS = "...";
    private static final int GAP = 2;

    /** The width of the table when none is given. */
    public static final int DEFAULT_WIDTH = 120;

    /**
     * The narrowest width of each column. Only the component, version and fixed in columns are shrunk when the table is
     * too wide, the others keep their width, which is their minimum.
     */
    private static final int[] MIN_WIDTHS = { 24, 14, -1, -1, 14, -1 };

    private FindingsTable() {
    }

    /**
     * Renders the findings of a scan in a table of {@link #DEFAULT_WIDTH} characters at most, see
     * {@link #lines(ScanResult, int)}.
     *
     * @param result the result of the scan
     * @return the lines of the table
     */
    public static List<String> lines(final ScanResult result) {
        return lines(result, DEFAULT_WIDTH);
    }

    /**
     * Renders the findings of a scan. The rows are sorted by component then by vulnerability. The analysis column is
     * only displayed when some components were checked against the Red Hat security data, as it is the only source of
     * an analysis.
     * <p>
     * When the table is wider than {@code maxWidth}, the component, version and fixed version columns are shrunk, the
     * widest first, and their values truncated with {@code ...}: a component keeps the end of its name (the artifact),
     * a version keeps its beginning. The table can still be wider than {@code maxWidth} if the other columns do not
     * leave enough room.
     *
     * @param result the result of the scan
     * @param maxWidth the width the table should not exceed
     * @return the lines of the table, a single line stating that nothing was found if there is no vulnerability
     */
    public static List<String> lines(final ScanResult result, final int maxWidth) {
        final List<String[]> rows = rows(result);
        if (rows.isEmpty()) {
            return List.of("No vulnerability found in " + result.totalComponents() + " components.");
        }
        final int columns = result.downstreamComponents() > 0 ? HEADERS.length : HEADERS.length - 1;
        final String[] headers = Arrays.copyOf(HEADERS, columns);
        final int[] widths = new int[columns];
        for (int i = 0; i < columns; i++) {
            widths[i] = headers[i].length();
        }
        final List<String[]> displayed = rows.stream().map(row -> Arrays.copyOf(row, columns)).toList();
        displayed.forEach(row -> {
            for (int i = 0; i < columns; i++) {
                widths[i] = Math.max(widths[i], row[i].length());
            }
        });
        shrink(widths, maxWidth);
        final List<String> lines = new ArrayList<>();
        lines.add(format(headers, widths));
        lines.add(separator(widths));
        displayed.forEach(row -> lines.add(format(fit(row, widths), widths)));
        lines.add("");
        final long components = rows.stream().map(r -> r[0] + ":" + r[1]).distinct().count();
        lines.add(result.vulnerabilities().size() + " vulnerabilities affecting " + components + " of "
                + result.totalComponents() + " components.");
        return lines;
    }

    /**
     * @param result the result of the scan
     * @return the table, as a multi-line string
     */
    public static String render(final ScanResult result) {
        return String.join(System.lineSeparator(), lines(result));
    }

    /** Narrows the widest shrinkable column, one character at a time, until the table fits. */
    private static void shrink(final int[] widths, final int maxWidth) {
        int total = Arrays.stream(widths).sum() + GAP * (widths.length - 1);
        while (total > maxWidth) {
            int widest = -1;
            for (int i = 0; i < widths.length; i++) {
                if (MIN_WIDTHS[i] >= 0 && widths[i] > MIN_WIDTHS[i] && (widest < 0 || widths[i] > widths[widest])) {
                    widest = i;
                }
            }
            if (widest < 0) {
                return;
            }
            widths[widest]--;
            total--;
        }
    }

    private static String[] fit(final String[] row, final int[] widths) {
        final String[] fitted = row.clone();
        for (int i = 0; i < fitted.length; i++) {
            if (fitted[i].length() > widths[i]) {
                final int kept = widths[i] - ELLIPSIS.length();
                // The component keeps its end, the artifact, the others their beginning
                fitted[i] = i == 0 ? ELLIPSIS + fitted[i].substring(fitted[i].length() - kept)
                        : fitted[i].substring(0, kept) + ELLIPSIS;
            }
        }
        return fitted;
    }

    private static List<String[]> rows(final ScanResult result) {
        final Map<String, SbomComponent> components = result.affectedComponents().stream()
                .collect(Collectors.toMap(SbomComponent::bomRef, Function.identity(), (a, b) -> a));
        // The same component can be present several times, e.g. a module of the server and a copy of it
        final Set<List<String>> seen = new HashSet<>();
        final List<String[]> rows = new ArrayList<>();
        for (VulnerabilityRecord vulnerability : result.vulnerabilities()) {
            for (AffectedComponent affected : vulnerability.affected()) {
                final SbomComponent component = components.get(affected.bomRef());
                final String name = component == null ? affected.bomRef() : component.displayName();
                final String version = component == null ? affected.version() : component.version();
                final String[] row = { name, version.isEmpty() ? NONE : version, vulnerability.id(),
                        severity(vulnerability), affected.fixedVersion() == null ? NONE : affected.fixedVersion(),
                        analysis(vulnerability) };
                if (seen.add(List.of(row))) {
                    rows.add(row);
                }
            }
        }
        rows.sort(Comparator.<String[], String> comparing(r -> r[0]).thenComparing(r -> r[1]).thenComparing(r -> r[2]));
        return rows;
    }

    /** The most severe rating of the vulnerability. */
    private static String severity(final VulnerabilityRecord vulnerability) {
        return vulnerability.ratings().stream()
                .map(SeverityRating::severity)
                .filter(s -> s != Severity.UNKNOWN)
                .min(Comparator.naturalOrder())
                .map(s -> s.name().toLowerCase(Locale.ROOT))
                .orElse(NONE);
    }

    private static String analysis(final VulnerabilityRecord vulnerability) {
        return vulnerability.analysis() == null ? NONE
                : vulnerability.analysis().state().name().toLowerCase(Locale.ROOT);
    }

    private static String format(final String[] cells, final int[] widths) {
        final StringBuilder line = new StringBuilder();
        for (int i = 0; i < cells.length; i++) {
            if (i > 0) {
                line.append(" ".repeat(GAP));
            }
            line.append(cells[i]);
            if (i < cells.length - 1) {
                line.append(" ".repeat(widths[i] - cells[i].length()));
            }
        }
        return line.toString();
    }

    private static String separator(final int[] widths) {
        final StringBuilder line = new StringBuilder();
        for (int i = 0; i < widths.length; i++) {
            if (i > 0) {
                line.append(" ".repeat(GAP));
            }
            line.append("-".repeat(widths[i]));
        }
        return line.toString();
    }
}
