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
import org.wildfly.cve.scanner.model.Owner;
import org.wildfly.cve.scanner.model.SbomComponent;
import org.wildfly.cve.scanner.model.Severity;
import org.wildfly.cve.scanner.model.SeverityRating;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;

/**
 * Renders the findings of a scan as a plain text table, one row per vulnerable component and vulnerability. A component
 * present several times in the SBOM is listed once, except a copy nested in another component (shaded or bundled into
 * it), which has its own row naming the component it is nested in.
 */
public final class FindingsTable {

    private static final String[] HEADERS = { "COMPONENT", "VERSION", "SHADED IN", "OWNER", "CVE", "SEVERITY", "EPSS",
            "KEV", "FIXED IN", "ANALYSIS" };
    private static final int SHADED = 2;
    private static final int OWNER = 3;
    private static final int CVE = 4;
    private static final int SEVERITY = 5;
    private static final int EPSS = 6;
    private static final int KEV = 7;
    private static final int FIXED_IN = 8;
    private static final int ANALYSIS = 9;
    private static final String NONE = "-";
    private static final String NOT_APPLICABLE = "not applicable";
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

    /** The width of the table when none is given. */
    public static final int DEFAULT_WIDTH = 120;

    /**
     * The narrowest width of each column. Only the component, version and fixed in columns are shrunk when the table is
     * too wide, the others keep their width, which is their minimum.
     */
    private static final int[] MIN_WIDTHS = { 24, 14, 14, -1, -1, -1, -1, -1, 14, -1 };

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
     * Renders the findings of a scan without colors, see {@link #lines(ScanResult, int, boolean)}.
     *
     * @param result the result of the scan
     * @param maxWidth the width the table should not exceed
     * @return the lines of the table
     */
    public static List<String> lines(final ScanResult result, final int maxWidth) {
        return lines(result, maxWidth, false);
    }

    /**
     * Renders the findings of a scan. The rows are sorted by component then by vulnerability. The analysis column is
     * only displayed when some components were checked against the Red Hat security data, or a vulnerability has an
     * analysis (for example one that does not apply to the Jakarta EE platform of the server). The {@code EPSS}
     * (probability of exploitation in the next 30 days) and {@code KEV} (known to be
     * exploited, from the CISA catalog) columns are each only displayed when the scan found their data. The
     * {@code SHADED IN} column is only displayed when a vulnerable component is nested in another one (shaded or bundled
     * into it): it names that component, and is {@code -} for a component of the top level. The {@code OWNER} column
     * ({@code application}, {@code server}) is only displayed when the SBOM has an application, see {@link Owner}: the
     * rows are sorted by owner, the application first, and a line by owner follows the summary.
     * <p>
     * When the table is wider than {@code maxWidth}, the component, version and fixed version columns are shrunk, the
     * widest first, and their values truncated with {@code ...}: a component keeps the end of its name (the artifact),
     * a version keeps its beginning. The table can still be wider than {@code maxWidth} if the other columns do not
     * leave enough room.
     *
     * With {@code color}, the header is bold, and the severity, the analysis, the known exploited flag, the component a
     * copy is shaded in and the counts of the summary are colored with ANSI escape sequences. The padding of the columns
     * is computed on the text only, so the columns stay aligned.
     *
     * @param result the result of the scan
     * @param maxWidth the width the table should not exceed
     * @param color whether to color the output
     * @return the lines of the table, a single line stating that nothing was found if there is no vulnerability
     */
    public static List<String> lines(final ScanResult result, final int maxWidth, final boolean color) {
        final List<Row> allRows = rows(result);
        if (allRows.isEmpty()) {
            return List.of("No vulnerability found in " + result.totalComponents() + " components.");
        }
        final List<String[]> rows = allRows.stream().map(Row::cells).toList();
        final boolean hasEpss = result.vulnerabilities().stream().anyMatch(v -> v.epss() != null);
        final boolean hasKev = result.vulnerabilities().stream().anyMatch(v -> v.knownExploited() != null);
        final boolean hasAnalysis = result.downstreamComponents() > 0
                || result.vulnerabilities().stream().anyMatch(v -> v.analysis() != null);
        final boolean hasShaded = rows.stream().anyMatch(r -> !r[SHADED].equals(NONE));
        final boolean hasOwners = result.hasApplication();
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
        lines.addAll(summary(result, rows, color));
        if (hasOwners) {
            ownerSummary(allRows).forEach(lines::add);
        }
        final List<String> cpeMatched = result.vulnerabilities().stream().filter(VulnerabilityRecord::cpeMatched)
                .map(VulnerabilityRecord::id).sorted().toList();
        if (!cpeMatched.isEmpty()) {
            lines.add("Lower confidence, found by matching the CPE in NVD (OSV.dev reports nothing for these "
                    + "components): " + String.join(", ", cpeMatched));
        }
        lines.addAll(notApplicableLines(result.vulnerabilities()));
        return lines;
    }

    /**
     * One line by reason for the vulnerabilities that a rule says do not apply, the vulnerabilities first:
     * {@code CVE-A, CVE-B: not applicable, <reason>}. They are kept in the report.
     *
     * @param vulnerabilities the vulnerabilities, the ones without a reason are ignored
     * @return the lines, none if no vulnerability does not apply
     */
    static List<String> notApplicableLines(final java.util.Collection<VulnerabilityRecord> vulnerabilities) {
        final Map<String, java.util.SortedSet<String>> byReason = new java.util.TreeMap<>();
        for (VulnerabilityRecord v : vulnerabilities) {
            if (v.notApplicable() != null) {
                byReason.computeIfAbsent(v.notApplicable(), k -> new java.util.TreeSet<>()).add(v.id());
            }
        }
        return byReason.entrySet().stream()
                .map(e -> String.join(", ", e.getValue()) + ": " + NOT_APPLICABLE + ", " + e.getKey()).toList();
    }

    /**
     * The summary, in the style of osv-scanner: the packages (distinct name and version, a copy shaded in another
     * component is not counted again), the vulnerabilities by severity, and how many vulnerabilities have a fixed
     * version. The two lines are short and are not folded at the width of the table.
     */
    private static List<String> summary(final ScanResult result, final List<String[]> rows, final boolean color) {
        final long packages = rows.stream().map(r -> r[0] + ":" + r[1]).distinct().count();
        final List<VulnerabilityRecord> vulnerabilities = result.vulnerabilities();
        final Map<Severity, Long> bySeverity = vulnerabilities.stream()
                .collect(Collectors.groupingBy(FindingsTable::highestSeverity, Collectors.counting()));
        // A rating of score 0 is "none" in the table: it has its own count, shown when there is one, not "Unknown"
        final long none = bySeverity.getOrDefault(Severity.NONE, 0L);
        final long unknown = bySeverity.entrySet().stream()
                .filter(e -> e.getKey() != Severity.CRITICAL && e.getKey() != Severity.HIGH
                        && e.getKey() != Severity.MEDIUM && e.getKey() != Severity.LOW && e.getKey() != Severity.NONE)
                .mapToLong(Map.Entry::getValue).sum();
        final long fixable = vulnerabilities.stream()
                .filter(v -> v.affected().stream().anyMatch(a -> a.fixedVersion() != null)).count();
        return List.of(
                "Total " + plural(packages, "package", "packages") + " affected by "
                        + plural(vulnerabilities.size(), "known vulnerability", "known vulnerabilities") + " ("
                        + count(bySeverity.getOrDefault(Severity.CRITICAL, 0L), "Critical", severityStyle(Severity.CRITICAL),
                                color)
                        + ", " + count(bySeverity.getOrDefault(Severity.HIGH, 0L), "High",
                                severityStyle(Severity.HIGH), color)
                        + ", " + count(bySeverity.getOrDefault(Severity.MEDIUM, 0L), "Medium",
                                severityStyle(Severity.MEDIUM), color)
                        + ", " + count(bySeverity.getOrDefault(Severity.LOW, 0L), "Low", severityStyle(Severity.LOW),
                                color)
                        + (none > 0 ? ", " + none + " None" : "") + ", " + unknown + " Unknown).",
                plural(fixable, "vulnerability", "vulnerabilities") + " can be fixed.");
    }

    /** A count and its label, colored when there is something to count. */
    private static String count(final long count, final String label, final String style, final boolean color) {
        final String text = count + " " + label;
        return color && count > 0 ? paint(text, style) : text;
    }

    private static String plural(final long count, final String singular, final String plural) {
        return count + " " + (count == 1 ? singular : plural);
    }

    /**
     * @param result the result of the scan
     * @return the table, as a multi-line string
     */
    public static String render(final ScanResult result) {
        return String.join(System.lineSeparator(), lines(result));
    }

    /** Narrows the widest shrinkable column, one character at a time, until the table fits. */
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
                // The component, and the component it is shaded in, keep their end, the artifact, the others their
                // beginning
                fitted[i] = shown[i] == 0 || shown[i] == SHADED
                        ? ELLIPSIS + fitted[i].substring(fitted[i].length() - kept)
                        : fitted[i].substring(0, kept) + ELLIPSIS;
            }
        }
        return fitted;
    }

    /** A row of the table, and who has to act on it. */
    private record Row(String[] cells, Owner owner) {
    }

    /** The order of the owners: the application first, the part the user can act on. */
    private static final Comparator<Owner> OWNER_ORDER = Comparator
            .<Owner, Integer> comparing(o -> o.type() == Owner.Type.APPLICATION ? 0 : o.type().ordinal() + 1)
            .thenComparing(Owner::name);

    private static List<Row> rows(final ScanResult result) {
        final Map<String, SbomComponent> components = result.affectedComponents().stream()
                .collect(Collectors.toMap(SbomComponent::bomRef, Function.identity(), (a, b) -> a));
        // The same component can be present several times, e.g. a module of the server and a copy of it. The rows
        // are the same, so it is listed once, but not a copy nested in another component: that one is another finding
        // as fixing the component does not fix the copy. The same component of two owners is two findings too, they
        // are not fixed by the same person.
        final Set<List<Object>> seen = new HashSet<>();
        final List<Row> rows = new ArrayList<>();
        for (VulnerabilityRecord vulnerability : result.vulnerabilities()) {
            for (AffectedComponent affected : vulnerability.affected()) {
                final SbomComponent component = components.get(affected.bomRef());
                final String name = component == null ? affected.bomRef() : component.displayName();
                final String version = component == null ? affected.version() : component.version();
                final Owner owner = component == null ? Owner.UNKNOWN : component.owner();
                final String shadedIn = component == null || !component.shaded() ? NONE : component.shadedIn();
                final String[] row = { name, version.isEmpty() ? NONE : version, shadedIn, owner(owner),
                        vulnerability.id(),
                        severity(vulnerability), epss(vulnerability), kev(vulnerability),
                        affected.fixedVersion() == null ? NONE : affected.fixedVersion(), analysis(vulnerability) };
                if (seen.add(List.of(List.of(row), owner))) {
                    rows.add(new Row(row, owner));
                }
            }
        }
        // The owner first, the component, its most severe vulnerabilities first, then the top level copy before the ones
        // nested in another component
        rows.sort(Comparator.<Row, Owner> comparing(Row::owner, OWNER_ORDER)
                .thenComparing(r -> r.cells()[0]).thenComparing(r -> r.cells()[1])
                .thenComparing(r -> Severity.fromLabel(r.cells()[SEVERITY]))
                .thenComparing(r -> r.cells()[CVE])
                .thenComparing(r -> r.cells()[SHADED].equals(NONE) ? "" : r.cells()[SHADED]));
        return rows;
    }

    /**
     * One line by owner: what it ships that is vulnerable, and how that is fixed. Only the owners with a finding are
     * listed.
     */
    private static List<String> ownerSummary(final List<Row> rows) {
        final Map<Owner, List<Row>> byOwner = new java.util.TreeMap<>(OWNER_ORDER);
        rows.forEach(r -> byOwner.computeIfAbsent(r.owner(), k -> new ArrayList<>()).add(r));
        final List<String> lines = new ArrayList<>();
        for (Map.Entry<Owner, List<Row>> group : byOwner.entrySet()) {
            final List<String[]> cells = group.getValue().stream().map(Row::cells).toList();
            final long packages = cells.stream().map(r -> r[0] + ":" + r[1]).distinct().count();
            final Set<String> cves = cells.stream().map(r -> r[CVE]).collect(Collectors.toSet());
            final long fixable = cells.stream().filter(r -> !r[FIXED_IN].equals(NONE)).map(r -> r[CVE]).distinct()
                    .count();
            final String action = group.getKey().action();
            lines.add(group.getKey().label() + ": " + plural(packages, "package", "packages") + ", "
                    + plural(cves.size(), "vulnerability", "vulnerabilities") + ", " + fixable
                    + " with a fixed version" + (action.isEmpty() ? "." : "; " + action + "."));
        }
        return lines;
    }

    /** The kind of owner, {@code -} when the SBOM does not tell. */
    private static String owner(final Owner owner) {
        return owner.known() ? owner.type().name().toLowerCase(Locale.ROOT) : NONE;
    }

    /** The most severe rating of the vulnerability, {@link Severity#UNKNOWN} if it has none. */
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

    /** The EPSS probability as a percentage. */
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

    /**
     * The state of the analysis, followed by {@code not_applicable(<rule>)} when a rule says the vulnerability does not
     * apply while the state says something else (for example {@code in_triage}, the state of Red Hat VEX).
     */
    static String analysis(final VulnerabilityRecord vulnerability) {
        final String state = vulnerability.analysis() == null ? NONE
                : vulnerability.analysis().state().name().toLowerCase(Locale.ROOT);
        if (vulnerability.notApplicable() == null || state.equals("not_affected")) {
            return state;
        }
        final String rule = vulnerability.notApplicableRule();
        final String notApplicable = rule == null ? "not_applicable" : "not_applicable(" + rule + ")";
        return state.equals(NONE) ? notApplicable : state + "," + notApplicable;
    }

    /** The styles of the cells of a row, {@code null} for a cell with none. */
    private static String[] styles(final int[] shown, final String[] row) {
        final String[] styles = new String[shown.length];
        for (int i = 0; i < shown.length; i++) {
            final String value = row[i];
            if (shown[i] == SEVERITY) {
                styles[i] = severityStyle(Severity.fromLabel(value));
            } else if (shown[i] == KEV && !value.equals(NONE)) {
                styles[i] = RED_BOLD;
            } else if (shown[i] == SHADED && !value.equals(NONE)) {
                styles[i] = MAGENTA;
            } else if (shown[i] == OWNER && value.equals("application")) {
                styles[i] = BOLD;
            } else if (shown[i] == ANALYSIS) {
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
