/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.model;

/**
 * The FIRST Exploit Prediction Scoring System (EPSS) estimate of a vulnerability: the probability it is exploited in the
 * next 30 days.
 *
 * @param score the probability, between 0 and 1
 * @param percentile the share of the scored vulnerabilities with a lower or equal score, between 0 and 1
 * @param date the date of the score, {@code yyyy-MM-dd}
 */
public record EpssScore(double score, double percentile, String date) {
}
