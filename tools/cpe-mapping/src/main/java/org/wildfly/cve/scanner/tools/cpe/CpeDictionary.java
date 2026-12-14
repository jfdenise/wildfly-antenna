/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.tools.cpe;

import java.util.List;

/**
 * The CPE dictionary of NVD, asked about a {@code vendor:product}.
 */
public interface CpeDictionary {

    /**
     * What the dictionary says about a product.
     *
     * @param status the state of the product
     * @param replacement the {@code vendor:product} that replaces a deprecated product, empty if the dictionary names none
     *        or the product is not deprecated
     * @param message why the product could not be checked, for {@link Status#FAILED}, else empty
     */
    record Entry(Status status, String replacement, String message) {

        static Entry of(final Status status) {
            return new Entry(status, "", "");
        }
    }

    enum Status {
        /** The dictionary has CPEs for the product, at least one is not deprecated. */
        CURRENT,
        /** Every CPE of the product is deprecated. */
        DEPRECATED,
        /** The dictionary has no CPE for the product. */
        UNKNOWN,
        /** The dictionary could not be queried. */
        FAILED
    }

    /**
     * @param vendorProduct {@code vendor:product}, a {@code +} written {@code \+} as in a CPE name
     * @return what the dictionary says about it
     */
    Entry lookUp(String vendorProduct);

    /**
     * Searches the dictionary for the products that have the words in their name or title. The words must be separated
     * by spaces: {@code commons io} finds {@code apache:commons_io}, {@code commons-io} finds nothing.
     *
     * @param keywords the words
     * @return the {@code vendor:product} of the CPEs that are not deprecated, sorted
     * @throws org.wildfly.cve.scanner.LookupException if the dictionary could not be queried
     */
    default List<String> search(final String keywords) {
        return List.of();
    }
}
