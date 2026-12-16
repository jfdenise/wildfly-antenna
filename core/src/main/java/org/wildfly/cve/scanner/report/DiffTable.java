/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.report;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

import org.wildfly.cve.scanner.diff.DiffEntry;
import org.wildfly.cve.scanner.diff.DiffStatus;
import org.wildfly.cve.scanner.diff.VulnerabilityDiff;
import org.wildfly.cve.scanner.model.Severity;
import org.wildfly.cve.scanner.model.SeverityRating;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;

/**
 * Renders the difference between two vulnerability scans as a plain text table.
 */
public final class DiffTable {

    private static final String[] HEADERS = { "STATUS", "COMPONENT", "BASELINE", "TARGET", "SHADED IN", "OWNER", "CVE",
            "SEVERITY", "EPSS", "KEV", "FIXED IN", "ANALYSIS" };

    private static final int STATUS = 0;
    private static final int COMPONENT = 1;
    private static final int BASELINE = 2;
    private static final int TARGET = 3;
    private static final int SHADED = 4;
    private static final int OWNER = 5;
    private static final int CVE = 6;
    private static final int SEVERITY = 7;
    private static final int EPSS = 8;
    private static final int KEV = 9;
    private static final int FIXED_IN = 10;
    private static final int ANALYSIS = 11;

    private static final String NONE = "-";
    private static final String ELLIPSIS = "...";
    private static final String ESC = "\u001b";
    private static final String BOLD = "1";
    private static final String RED = "31";
    private static final String RED_BOLD = "1;31";
    private static final String GREEN = "32";
    private static final String YELLOW = "33";
    private static final String MAGENTA = "35";
    private static final String CYAN = "36";
    private static final int GAP = 2;

    /** The default width of the table. */
    public static final int DEFAULT_WIDTH = 120;

    private static final int[] MIN_WIDTHS = { -1, 24, 15, 15, 14, -1, -1, -1, -1, -1, 12, -1 };

    private DiffTable() {
    }

    /**
     * @param diff the vulnerability diff
     * @return the formatted table lines at default width without color
     */
    public static List<String> lines(final VulnerabilityDiff diff) {
        return lines(diff, DEFAULT_WIDTH, false);
    }

    /**
     * @param diff the vulnerability diff
     * @param maxWidth the maximum width
     * @return the formatted table lines without color
     */
    public static List<String> lines(final VulnerabilityDiff diff, final int maxWidth) {
        return lines(diff, maxWidth, false);
    }

    /**
     * @param diff the vulnerability diff
     * @param maxWidth the maximum width
     * @param color whether to apply ANSI color codes
     * @return the formatted table lines
     */
    public static List<String> lines(final VulnerabilityDiff diff, final int maxWidth, final boolean color) {
        final List<DiffEntry> all = diff.all();
        if (all.isEmpty()) {
            return List.of("No vulnerability difference found.");
        }

        final List<String[]> rows = rows(all);
        final boolean hasEpss = all.stream().anyMatch(e -> e.vulnerability().epss() != null);
        final boolean hasKev = all.stream().anyMatch(e -> e.vulnerability().knownExploited() != null);
        final boolean hasShaded = all.stream().anyMatch(DiffEntry::shaded);
        final boolean hasAnalysis = all.stream().anyMatch(e -> e.vulnerability().analysis() != null);
        final boolean hasOwners = diff.baseline().hasApplication() || diff.target().hasApplication();

        final int[] shown = java.util.stream.IntStream.range(0, HEADERS.length)
                .filter(i -> (i != ANALYSIS || hasAnalysis) && (i != EPSS || hasEpss) && (i != KEV || hasKev)
                        && (i != SHADED || hasShaded) && (i != OWNER || hasOwners))
                .toArray();

        final int columns = shown.length;
        final String[] headers = Arrays.stream(shown).mapToObj(i -> HEADERS[i]).toArray(String[]::new);
        final int[] widths = new int[columns];
        for (int i = 0; i < columns; i++) {
            widths[i] = headers[i].length();
        }

        final List<String[]> displayed = rows.stream()
                .map(row -> Arrays.stream(shown).mapToObj(i -> row[i]).toArray(String[]::new)).toList();
        displayed.forEach(row -> {
            for (int i = 0; i < columns; i++) {
                widths[i] = Math.max(widths[i], row[i].length());
            }
        });

        final int[] minWidths = Arrays.stream(shown).map(i -> MIN_WIDTHS[i]).toArray();
        shrink(widths, minWidths, maxWidth);

        final List<String> lines = new ArrayList<>();
        final String[] headerStyles = new String[columns];
        Arrays.fill(headerStyles, BOLD);
        lines.add(format(headers, widths, color ? headerStyles : null));
        lines.add(separator(widths));
        displayed.forEach(row -> lines.add(format(fit(row, widths, shown), widths, color ? styles(shown, row) : null)));
        lines.add("");
        lines.addAll(summary(diff, color));
        if (all.stream().anyMatch(DiffEntry::notInManifest)) {
            lines.add("'" + DiffEntry.NOT_IN_MANIFEST + "': the manifests have no stream for this artifact.");
        }
        if (all.stream().anyMatch(DiffEntry::notManaged)) {
            lines.add("'" + DiffEntry.NOT_MANAGED + "': a dependency of the application, not managed by the "
                    + "manifests. It is fixed by upgrading it in the application.");
        }
        lines.addAll(FindingsTable.notApplicableLines(all.stream().map(DiffEntry::vulnerability).toList()));
        return lines;
    }

    /**
     * @param diff the vulnerability diff
     * @return the table as a multi-line string
     */
    public static String render(final VulnerabilityDiff diff) {
        return String.join(System.lineSeparator(), lines(diff));
    }

    private static List<String> summary(final VulnerabilityDiff diff, final boolean color) {
        final List<String> lines = new ArrayList<>();
        final String fixedStr = statusSummary(diff.fixed(), "fixed", GREEN, color);
        final String introStr = statusSummary(diff.introduced(), "introduced", RED_BOLD, color);
        final String unresStr = statusSummary(diff.unresolved(), "unresolved", YELLOW, color);

        lines.add("Diff summary: " + fixedStr + ", " + introStr + ", " + unresStr + ".");
        return lines;
    }

    private static String statusSummary(final List<DiffEntry> entries, final String label, final String style,
            final boolean color) {
        final long count = entries.size();
        final String text = count + " " + label;
        if (count == 0) {
            return text;
        }
        final Map<Severity, Long> bySeverity = entries.stream()
                .map(DiffEntry::vulnerability)
                .collect(Collectors.groupingBy(DiffTable::highestSeverity, Collectors.counting()));
        final List<String> parts = new ArrayList<>();
        if (bySeverity.containsKey(Severity.CRITICAL)) {
            parts.add(bySeverity.get(Severity.CRITICAL) + " Critical");
        }
        if (bySeverity.containsKey(Severity.HIGH)) {
            parts.add(bySeverity.get(Severity.HIGH) + " High");
        }
        if (bySeverity.containsKey(Severity.MEDIUM)) {
            parts.add(bySeverity.get(Severity.MEDIUM) + " Medium");
        }
        if (bySeverity.containsKey(Severity.LOW)) {
            parts.add(bySeverity.get(Severity.LOW) + " Low");
        }
        final String details = parts.isEmpty() ? "" : " (" + String.join(", ", parts) + ")";
        return (color ? paint(text, style) : text) + details;
    }

    private static List<String[]> rows(final List<DiffEntry> entries) {
        final List<String[]> rows = new ArrayList<>();
        for (DiffEntry entry : entries) {
            final VulnerabilityRecord v = entry.vulnerability();
            final String[] row = {
                    entry.status().label(),
                    entry.component(),
                    entry.baselineVersion(),
                    entry.targetVersion(),
                    entry.shadedIn(),
                    owner(entry),
                    v.id(),
                    severity(v),
                    epss(v),
                    kev(v),
                    entry.fixedVersion() == null ? NONE : entry.fixedVersion(),
                    FindingsTable.analysis(v)
            };
            rows.add(row);
        }
        return rows;
    }

    /** The kind of owner, {@code -} when the SBOM does not tell. */
    private static String owner(final DiffEntry entry) {
        return entry.owner().known() ? entry.owner().type().name().toLowerCase(Locale.ROOT) : NONE;
    }

    private static Severity highestSeverity(final VulnerabilityRecord vulnerability) {
        return vulnerability.ratings().stream()
                .map(SeverityRating::severity)
                .filter(s -> s != Severity.UNKNOWN)
                .min(Comparator.naturalOrder())
                .orElse(Severity.UNKNOWN);
    }

    private static String severity(final VulnerabilityRecord vulnerability) {
        final Severity severity = highestSeverity(vulnerability);
        return severity == Severity.UNKNOWN ? NONE : severity.name().toLowerCase(Locale.ROOT);
    }

    private static String epss(final VulnerabilityRecord vulnerability) {
        if (vulnerability.epss() == null) {
            return NONE;
        }
        final double percent = vulnerability.epss().score() * 100;
        return percent < 0.1 ? "<0.1%" : String.format(Locale.ROOT, "%.1f%%", percent);
    }

    private static String kev(final VulnerabilityRecord vulnerability) {
        return vulnerability.knownExploited() == null ? NONE : "yes";
    }

    private static void shrink(final int[] widths, final int[] minWidths, final int maxWidth) {
        int total = Arrays.stream(widths).sum() + GAP * (widths.length - 1);
        while (total > maxWidth) {
            int widest = -1;
            for (int i = 0; i < widths.length; i++) {
                if (minWidths[i] >= 0 && widths[i] > minWidths[i] && (widest < 0 || widths[i] > widths[widest])) {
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

    private static String[] fit(final String[] row, final int[] widths, final int[] shown) {
        final String[] fitted = row.clone();
        for (int i = 0; i < fitted.length; i++) {
            if (fitted[i].length() > widths[i]) {
                final int kept = widths[i] - ELLIPSIS.length();
                final int originalCol = shown[i];
                fitted[i] = originalCol == COMPONENT || originalCol == SHADED
                        ? ELLIPSIS + fitted[i].substring(fitted[i].length() - kept)
                        : fitted[i].substring(0, kept) + ELLIPSIS;
            }
        }
        return fitted;
    }

    private static String[] styles(final int[] shown, final String[] row) {
        final String[] styles = new String[shown.length];
        for (int i = 0; i < shown.length; i++) {
            final String value = row[i];
            final int col = shown[i];
            if (col == STATUS) {
                if ("fixed".equals(value)) {
                    styles[i] = GREEN;
                } else if ("introduced".equals(value)) {
                    styles[i] = RED_BOLD;
                } else if ("unresolved".equals(value)) {
                    styles[i] = YELLOW;
                }
            } else if (col == SEVERITY) {
                styles[i] = severityStyle(Severity.fromLabel(value));
            } else if (col == KEV && !value.equals(NONE)) {
                styles[i] = RED_BOLD;
            } else if (col == SHADED && !value.equals(NONE)) {
                styles[i] = MAGENTA;
            } else if (col == OWNER && value.equals("application")) {
                styles[i] = BOLD;
            } else if (col == ANALYSIS) {
                styles[i] = analysisStyle(value);
            }
        }
        return styles;
    }

    private static String severityStyle(final Severity severity) {
        switch (severity) {
            case CRITICAL:
                return RED_BOLD;
            case HIGH:
                return RED;
            case MEDIUM:
                return YELLOW;
            case LOW:
                return CYAN;
            default:
                return null;
        }
    }

    private static String analysisStyle(final String analysis) {
        // The state is the first part of "<state>, not applicable"
        final String state = analysis.split(",")[0];
        switch (state) {
            case "resolved":
            case "not_affected":
                return GREEN;
            case "in_triage":
                return YELLOW;
            default:
                return null;
        }
    }

    private static String paint(final String text, final String style) {
        return ESC + "[" + style + "m" + text + ESC + "[0m";
    }

    private static String format(final String[] cells, final int[] widths, final String[] styles) {
        final StringBuilder line = new StringBuilder();
        for (int i = 0; i < cells.length; i++) {
            if (i > 0) {
                line.append(" ".repeat(GAP));
            }
            line.append(styles == null || styles[i] == null ? cells[i] : paint(cells[i], styles[i]));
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
