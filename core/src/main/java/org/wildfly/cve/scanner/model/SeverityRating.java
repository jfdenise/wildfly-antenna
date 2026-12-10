/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

/**
 * A severity rating of a vulnerability.
 *
 * @param source the source of the rating
 * @param score the numeric score, may be {@code null} if the source did not publish one
 * @param severity the qualitative severity
 * @param method the scoring method
 * @param vector the scoring vector, may be {@code null}
 */
public record SeverityRating(SourceRef source, Double score, Severity severity, ScoringMethod method, String vector) {
}
