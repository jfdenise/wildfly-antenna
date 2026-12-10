/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.util;

import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;

/**
 * Null-safe accessors for the JSON documents returned by the data sources.
 */
public final class Json {

    private static final Pattern CWE = Pattern.compile("CWE-(\\d+)");

    private Json() {
    }

    /**
     * @param node an object node
     * @param field a field name
     * @return the text value of the field, the empty string if it is missing, null or not a value
     */
    public static String text(final JsonNode node, final String field) {
        final JsonNode value = node.path(field);
        return value.isValueNode() && !value.isNull() ? value.asText() : "";
    }

    /**
     * @param node an object node
     * @param field a field holding an array of strings
     * @return the string elements, empty if the field is missing
     */
    public static List<String> strings(final JsonNode node, final String field) {
        final List<String> values = new ArrayList<>();
        for (JsonNode element : node.path(field)) {
            if (element.isValueNode() && !element.isNull()) {
                values.add(element.asText());
            }
        }
        return values;
    }

    /**
     * Parses a timestamp or a plain date.
     *
     * @param value an ISO 8601 date or date-time, may be {@code null}
     * @return the instant, {@code null} if the value is empty or not parseable
     */
    public static Instant instant(final String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return OffsetDateTime.parse(value).toInstant();
        } catch (DateTimeParseException ignored) {
            // try the next format
        }
        try {
            return LocalDate.parse(value).atStartOfDay().toInstant(ZoneOffset.UTC);
        } catch (DateTimeParseException ignored) {
            return null;
        }
    }

    /**
     * @param value a text such as {@code CWE-79}
     * @return the CWE number, {@code null} if the text holds none
     */
    public static Integer cweNumber(final String value) {
        if (value == null) {
            return null;
        }
        final Matcher m = CWE.matcher(value);
        return m.find() ? Integer.valueOf(m.group(1)) : null;
    }
}
