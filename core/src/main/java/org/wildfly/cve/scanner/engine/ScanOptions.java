/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.engine;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.Objects;

import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.jvm.JvmSpec;

/**
 * Settings of a scan.
 */
public final class ScanOptions {

    /** The name of the default cache directory, in the home directory of the user. */
    public static final String DEFAULT_CACHE_DIRECTORY_NAME = ".wildfly-antenna-cache";

    /** The default directory caching the answers of the services, shared by every front end of the scanner. */
    public static final Path DEFAULT_CACHE_DIRECTORY = Paths.get(System.getProperty("user.home"),
            DEFAULT_CACHE_DIRECTORY_NAME);

    /** How long the answers of OSV.dev and Red Hat are used before they are asked again, by default. */
    public static final Duration DEFAULT_CACHE_MAX_AGE = Duration.ofHours(24);

    /**
     * The documents (an OSV advisory, a Red Hat VEX document) are kept this many times longer than the lists of
     * advisories: a document only matters when a list still names it, and it changes less often.
     */
    public static final int DOCUMENT_MAX_AGE_FACTOR = 7;

    private static final int DEFAULT_WORKERS = 20;
    private static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(30);

    private final Path cacheDirectory;
    private final Duration cacheMaxAge;
    private final int workers;
    private final Duration timeout;
    private final String cpeOverride;
    private final String suppressions;
    private final boolean kev;
    private final boolean epss;
    private final boolean nvdFallback;
    private final String cpeMappings;
    private final String nvdApiKey;
    private final JvmSpec jvm;
    private final ScanLog log;

    private ScanOptions(final Builder builder) {
        this.cacheDirectory = builder.cacheDirectory;
        this.cacheMaxAge = builder.cacheMaxAge;
        this.workers = builder.workers;
        this.timeout = builder.timeout;
        this.cpeOverride = builder.cpeOverride;
        this.suppressions = builder.suppressions;
        this.kev = builder.kev;
        this.epss = builder.epss;
        this.nvdFallback = builder.nvdFallback;
        this.cpeMappings = builder.cpeMappings;
        this.nvdApiKey = builder.nvdApiKey;
        this.jvm = builder.jvm;
        this.log = builder.log;
    }

    public static Builder builder() {
        return new Builder();
    }

    /**
     * @return the directory caching the answers of the services, {@code null} to disable caching
     */
    public Path cacheDirectory() {
        return cacheDirectory;
    }

    /**
     * @return how long a cached list of advisories (OSV.dev packages, Red Hat packages) is used before it is asked
     *         again
     */
    public Duration cacheMaxAge() {
        return cacheMaxAge;
    }

    /**
     * @return how long a cached document (an OSV advisory, a Red Hat VEX document) is used before it is downloaded again
     */
    public Duration documentMaxAge() {
        return cacheMaxAge.multipliedBy(DOCUMENT_MAX_AGE_FACTOR);
    }

    /**
     * @return the number of concurrent requests
     */
    public int workers() {
        return workers;
    }

    /**
     * @return the timeout of a request
     */
    public Duration timeout() {
        return timeout;
    }

    /**
     * @return the CPE replacing the ones declared by the SBOM, or {@code null}
     */
    public String cpeOverride() {
        return cpeOverride;
    }

    /**
     * @return the file or {@code https://} URL of the vulnerabilities triaged as not affecting the components,
     *         {@code null} for none. They are only read and applied for an SBOM that contains no Red Hat built
     *         component (an upstream WildFly SBOM).
     */
    public String suppressions() {
        return suppressions;
    }

    /**
     * @return whether the vulnerabilities found are looked up in the CISA Known Exploited Vulnerabilities catalog, to
     *         tell which ones are known to be exploited ({@code false} by default)
     */
    public boolean kev() {
        return kev;
    }

    /**
     * @return whether the vulnerabilities found are looked up in FIRST EPSS, to get their probability of exploitation
     *         ({@code false} by default)
     */
    public boolean epss() {
        return epss;
    }

    /**
     * @return whether NVD is asked about the components OSV.dev reports nothing for and that have a known CPE, see
     *         {@link org.wildfly.cve.scanner.nvd.CpeMappings}
     */
    public boolean nvdFallback() {
        return nvdFallback;
    }

    /**
     * @return the file or {@code https://} URL of the CPE mappings, {@code null} for the bundled ones
     */
    public String cpeMappings() {
        return cpeMappings;
    }

    /**
     * @return the NVD API key raising the request rate limit, {@code null} for none
     */
    public String nvdApiKey() {
        return nvdApiKey;
    }

    /**
     * @return the JVM whose vulnerabilities are reported with the ones of the components, {@code null} (the default
     *         of the library) for none
     */
    public JvmSpec jvm() {
        return jvm;
    }

    /**
     * @return the log receiving the progress of the scan
     */
    public ScanLog log() {
        return log;
    }

    public static final class Builder {
        private Path cacheDirectory;
        private Duration cacheMaxAge = DEFAULT_CACHE_MAX_AGE;
        private int workers = DEFAULT_WORKERS;
        private Duration timeout = DEFAULT_TIMEOUT;
        private String cpeOverride;
        private String suppressions;
        private boolean kev;
        private boolean epss;
        private boolean nvdFallback;
        private String cpeMappings;
        private String nvdApiKey;
        private JvmSpec jvm;
        private ScanLog log = ScanLog.NONE;

        private Builder() {
        }

        /**
         * @param cacheDirectory the directory caching the answers of the services, {@code null} (the default) to disable
         *        caching
         * @return this builder
         */
        public Builder cacheDirectory(final Path cacheDirectory) {
            this.cacheDirectory = cacheDirectory;
            return this;
        }

        /**
         * @param cacheMaxAge how long a cached answer of OSV.dev or Red Hat is used before it is asked again, 24 hours
         *        by default. When the service cannot be reached the older answer is used, with a warning.
         * @return this builder
         */
        public Builder cacheMaxAge(final Duration cacheMaxAge) {
            Objects.requireNonNull(cacheMaxAge, "cacheMaxAge");
            if (cacheMaxAge.isNegative() || cacheMaxAge.isZero()) {
                throw new IllegalArgumentException("The cache max age must be positive");
            }
            this.cacheMaxAge = cacheMaxAge;
            return this;
        }

        public Builder workers(final int workers) {
            this.workers = workers;
            return this;
        }

        public Builder timeout(final Duration timeout) {
            this.timeout = Objects.requireNonNull(timeout, "timeout");
            return this;
        }

        public Builder cpeOverride(final String cpeOverride) {
            this.cpeOverride = cpeOverride == null || cpeOverride.isBlank() ? null : cpeOverride.trim();
            return this;
        }

        /**
         * @param suppressions the file or {@code https://} URL (see
         *        {@link org.wildfly.cve.scanner.suppression.SuppressionsSource#WILDFLY_DEFAULT}) of the vulnerabilities
         *        triaged as not affecting the components, {@code null} (the default) for none. Only read and applied
         *        when the SBOM contains no Red Hat built component (an upstream WildFly SBOM), never to a JBoss EAP
         *        SBOM.
         * @return this builder
         */
        public Builder suppressions(final String suppressions) {
            this.suppressions = suppressions == null || suppressions.isBlank() ? null : suppressions.trim();
            return this;
        }

        /**
         * @param kev whether to enrich the vulnerabilities found with the CISA Known Exploited Vulnerabilities catalog,
         *        {@code false} by default
         * @return this builder
         */
        public Builder kev(final boolean kev) {
            this.kev = kev;
            return this;
        }

        /**
         * @param epss whether to enrich the vulnerabilities found with the FIRST EPSS scores, {@code false} by default
         * @return this builder
         */
        public Builder epss(final boolean epss) {
            this.epss = epss;
            return this;
        }

        /**
         * @param nvdFallback whether to ask NVD about the components OSV.dev reports nothing for and whose artifact is
         *        in the CPE mappings, {@code false} by default
         * @return this builder
         */
        public Builder nvdFallback(final boolean nvdFallback) {
            this.nvdFallback = nvdFallback;
            return this;
        }

        /**
         * @param cpeMappings the file or {@code https://} URL of the Maven artifact to CPE mappings, {@code null} (the
         *        default) for the ones bundled with the scanner
         * @return this builder
         */
        public Builder cpeMappings(final String cpeMappings) {
            this.cpeMappings = cpeMappings == null || cpeMappings.isBlank() ? null : cpeMappings.trim();
            return this;
        }

        /**
         * @param nvdApiKey the NVD API key, {@code null} (the default) for none. Without it NVD allows 5 requests per
         *        30 seconds.
         * @return this builder
         */
        public Builder nvdApiKey(final String nvdApiKey) {
            this.nvdApiKey = nvdApiKey == null || nvdApiKey.isBlank() ? null : nvdApiKey.trim();
            return this;
        }

        /**
         * @param jvm the JVM whose OpenJDK vulnerabilities are reported with the ones of the components, {@code null}
         *        (the default) for none
         * @return this builder
         */
        public Builder jvm(final JvmSpec jvm) {
            this.jvm = jvm;
            return this;
        }

        public Builder log(final ScanLog log) {
            this.log = Objects.requireNonNull(log, "log");
            return this;
        }

        public ScanOptions build() {
            return new ScanOptions(this);
        }
    }
}
