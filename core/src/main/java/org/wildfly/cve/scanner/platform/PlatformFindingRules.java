/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.platform;

import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.wildfly.cve.scanner.jvm.JvmSpec;
import org.wildfly.cve.scanner.model.Analysis;
import org.wildfly.cve.scanner.model.AnalysisState;
import org.wildfly.cve.scanner.model.Justification;
import org.wildfly.cve.scanner.model.VulnerabilityRecord;

/**
 * The rules telling that a vulnerability does not apply to some Jakarta EE platforms, for example the ones about the
 * Security Manager, that Jakarta EE 11 no longer supports. See {@code /jakartaee-rules.properties}.
 * <p>
 * A vulnerability a rule applies to is not removed: it gets an analysis stating that it is not affected, naming the
 * rule, see {@link #apply(Iterable, PlatformDetection)}.
 *
 * @param rules the rules, by id
 */
public record PlatformFindingRules(Map<String, Rule> rules) {

    /** The rules bundled with the scanner. */
    public static final String BUNDLED = "/jakartaee-rules.properties";

    private static final Pattern KEY = Pattern.compile("rule\\.([^.]+)\\.(platforms|reason|min-java|java-reason|ids)");

    public PlatformFindingRules {
        rules = Map.copyOf(rules);
    }

    /**
     * A rule. It applies to curated vulnerabilities only: the text of a description cannot tell a vulnerability that
     * requires an environment from one that is mitigated by it. They do not apply to some platforms, or to a JVM of a
     * feature release high enough, or both.
     *
     * @param id the id of the rule
     * @param platforms the ids of the platforms the vulnerabilities it matches do not apply to, may be empty
     * @param reason why they do not apply to these platforms
     * @param minJava the first feature release of the JVM the vulnerabilities do not apply to, {@code 0} if the JVM is
     *        not a condition
     * @param javaReason why they do not apply to such a JVM
     * @param ids the ids of the vulnerabilities the rule applies to
     */
    public record Rule(String id, Set<String> platforms, String reason, int minJava, String javaReason,
            Set<String> ids) {

        public Rule {
            platforms = Set.copyOf(platforms);
            ids = Set.copyOf(ids);
        }

        boolean matches(final VulnerabilityRecord vulnerability) {
            return ids.contains(vulnerability.id());
        }

        boolean appliesToJava(final JvmSpec jvm) {
            return minJava > 0 && jvm != null && jvm.feature() >= minJava;
        }
    }

    /**
     * @return the rules bundled with the scanner
     */
    public static PlatformFindingRules bundled() {
        try (InputStream in = PlatformFindingRules.class.getResourceAsStream(BUNDLED)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource " + BUNDLED);
            }
            return parse(new String(in.readAllBytes(), StandardCharsets.UTF_8), BUNDLED);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read " + BUNDLED + ": " + e.getMessage(), e);
        }
    }

    /**
     * @param text the content of a properties file
     * @param source where the text comes from, for the error messages
     * @return the rules
     * @throws IllegalArgumentException if the content is invalid
     */
    public static PlatformFindingRules parse(final String text, final String source) {
        final Properties properties = new Properties();
        try {
            properties.load(new StringReader(text));
        } catch (IOException | IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid rules " + source + ": " + e.getMessage(), e);
        }
        final Map<String, Map<String, String>> values = new TreeMap<>();
        for (String key : properties.stringPropertyNames()) {
            final Matcher matcher = KEY.matcher(key);
            if (!matcher.matches()) {
                throw new IllegalArgumentException("Invalid rules " + source + ": unexpected key '" + key + "'");
            }
            values.computeIfAbsent(matcher.group(1), id -> new TreeMap<>())
                    .put(matcher.group(2), properties.getProperty(key).trim());
        }
        final Map<String, Rule> rules = new TreeMap<>();
        for (Map.Entry<String, Map<String, String>> entry : values.entrySet()) {
            rules.put(entry.getKey(), rule(entry.getKey(), entry.getValue(), source));
        }
        return new PlatformFindingRules(rules);
    }

    private static Rule rule(final String id, final Map<String, String> values, final String source) {
        final String prefix = "Invalid rules " + source + ": rule " + id + " ";
        final Set<String> platforms = list(values.get("platforms"));
        int minJava = 0;
        if (values.containsKey("min-java")) {
            try {
                minJava = Integer.parseInt(values.get("min-java"));
            } catch (NumberFormatException e) {
                minJava = 0;
            }
            if (minJava <= 0) {
                throw new IllegalArgumentException(prefix + "has an invalid min-java '" + values.get("min-java")
                        + "', expected a feature release such as 24");
            }
        }
        if (platforms.isEmpty() && minJava == 0) {
            throw new IllegalArgumentException(prefix + "has no platforms nor min-java");
        }
        final String reason = values.get("reason");
        if (!platforms.isEmpty() && (reason == null || reason.isEmpty())) {
            throw new IllegalArgumentException(prefix + "has no reason");
        }
        final String javaReason = values.get("java-reason");
        if (minJava > 0 && (javaReason == null || javaReason.isEmpty())) {
            throw new IllegalArgumentException(prefix + "has no java-reason");
        }
        final Set<String> ids = list(values.get("ids"));
        if (ids.isEmpty()) {
            throw new IllegalArgumentException(prefix + "has no ids");
        }
        return new Rule(id, platforms, reason, minJava, javaReason, ids);
    }

    private static Set<String> list(final String value) {
        final Set<String> result = new TreeSet<>();
        if (value != null) {
            Arrays.stream(value.split(",")).map(String::trim).filter(s -> !s.isEmpty()).forEach(result::add);
        }
        return result;
    }

    /**
     * Same as {@link #apply(Iterable, PlatformDetection, JvmSpec)} with no JVM.
     *
     * @param vulnerabilities the vulnerabilities of the scan
     * @param detection the platform of the scanned server
     * @return the ids of the vulnerabilities marked, in the order of {@code vulnerabilities}
     */
    public List<String> apply(final Iterable<VulnerabilityRecord> vulnerabilities, final PlatformDetection detection) {
        return apply(vulnerabilities, detection, null);
    }

    /**
     * Marks the vulnerabilities that do not apply to the detected platform, or to the JVM: their analysis becomes
     * {@link AnalysisState#NOT_AFFECTED}, justified by {@link Justification#REQUIRES_ENVIRONMENT} and naming the rule,
     * and {@link VulnerabilityRecord#notApplicable()} gives the reason. Either condition is enough, and the reason
     * says both when both hold. The platform is only a condition when it is detected, the JVM only when there is one.
     * <p>
     * A vulnerability that already has an analysis (Red Hat VEX, triage) keeps its state and justification, they are
     * more specific than a rule. The analysis then says both: the rule is appended to its detail, and
     * {@link VulnerabilityRecord#notApplicable()} is set.
     *
     * @param vulnerabilities the vulnerabilities of the scan
     * @param detection the platform of the scanned server
     * @param jvm the JVM the server runs on, {@code null} if unknown
     * @return the ids of the vulnerabilities marked, in the order of {@code vulnerabilities}
     */
    public List<String> apply(final Iterable<VulnerabilityRecord> vulnerabilities, final PlatformDetection detection,
            final JvmSpec jvm) {
        final List<String> marked = new ArrayList<>();
        final String platform = detection.platform() == null ? null : detection.platform().id();
        for (VulnerabilityRecord vulnerability : vulnerabilities) {
            for (Rule rule : rules.values()) {
                if (!rule.matches(vulnerability)) {
                    continue;
                }
                final List<String> reasons = new ArrayList<>();
                if (platform != null && rule.platforms().contains(platform)) {
                    reasons.add("on " + detection.platform().name() + ", rule " + rule.id() + ": " + rule.reason());
                }
                if (rule.appliesToJava(jvm)) {
                    reasons.add("on Java " + jvm.feature() + " (" + jvm.display() + "), rule " + rule.id() + ": "
                            + rule.javaReason());
                }
                if (reasons.isEmpty()) {
                    continue;
                }
                final String reason = String.join(" and ", reasons);
                final String statement = "Does not apply " + reason;
                final Analysis existing = vulnerability.analysis();
                if (existing == null) {
                    vulnerability.analysis(
                            new Analysis(AnalysisState.NOT_AFFECTED, Justification.REQUIRES_ENVIRONMENT, statement));
                } else {
                    final String detail = existing.detail() == null || existing.detail().isBlank() ? statement
                            : existing.detail() + " | " + statement;
                    vulnerability.analysis(new Analysis(existing.state(), existing.justification(), detail));
                }
                vulnerability.notApplicable(reason).notApplicableRule(rule.id());
                marked.add(vulnerability.id());
                break;
            }
        }
        return marked;
    }
}
