/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.suppression;

import java.time.LocalDate;
import java.util.Collection;
import java.util.Set;
import java.util.regex.Pattern;

import org.wildfly.cve.scanner.model.SbomComponent;

/**
 * A triaged vulnerability that does not affect a component: the vulnerability is not reported for the components the
 * rule matches.
 *
 * @param id the identifier of the rule
 * @param purl the regular expression the package URL of the component must match, {@code null} when not constrained
 * @param filePath the regular expression the location of the component must match, {@code null} when not constrained
 * @param vulnerabilities the suppressed vulnerability ids, upper case
 * @param until the last day the rule applies, {@code null} for no limit
 */
record Suppression(String id, Pattern purl, Pattern filePath, Set<String> vulnerabilities, LocalDate until) {

    boolean isExpired(final LocalDate today) {
        return until != null && today.isAfter(until);
    }

    /**
     * @param component a component
     * @param ids the upper case ids of a vulnerability (OSV id and CVE aliases)
     * @return whether this rule suppresses one of the ids on the component
     */
    boolean suppresses(final SbomComponent component, final Collection<String> ids) {
        if (ids.stream().noneMatch(vulnerabilities::contains)) {
            return false;
        }
        if (purl != null && !purl.matcher(component.purl()).matches()) {
            return false;
        }
        return filePath == null || matchesLocation(component.location());
    }

    /**
     * The location of a component nested in an archive uses {@code !} as separator, it is matched as given and as a
     * path.
     */
    private boolean matchesLocation(final String location) {
        return !location.isEmpty()
                && (filePath.matcher(location).matches() || filePath.matcher(location.replace('!', '/')).matches());
    }
}
