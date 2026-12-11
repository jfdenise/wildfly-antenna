/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.engine;

import java.nio.file.Path;
import java.time.Duration;
import java.util.Objects;

import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.sbom.CpeScope;

/**
 * Settings of a scan.
 */
public final class ScanOptions {

    private static final int DEFAULT_WORKERS = 20;
    private static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(30);

    private final Path cacheDirectory;
    private final int workers;
    private final Duration timeout;
    private final CpeScope cpeScope;
    private final String cpeOverride;
    private final String suppressions;
    private final boolean exploitData;
    private final boolean nvdFallback;
    private final String cpeMappings;
    private final String nvdApiKey;
    private final ScanLog log;

    private ScanOptions(final Builder builder) {
        this.cacheDirectory = builder.cacheDirectory;
        this.workers = builder.workers;
        this.timeout = builder.timeout;
        this.cpeScope = builder.cpeScope;
        this.cpeOverride = builder.cpeOverride;
        this.suppressions = builder.suppressions;
        this.exploitData = builder.exploitData;
        this.nvdFallback = builder.nvdFallback;
        this.cpeMappings = builder.cpeMappings;
        this.nvdApiKey = builder.nvdApiKey;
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
     * @return which components use the product CPE
     */
    public CpeScope cpeScope() {
        return cpeScope;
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
     * @return whether the vulnerabilities found are looked up in the CISA KEV catalog and in FIRST EPSS, to tell which
     *         ones are actively exploited or likely to be (the default)
     */
    public boolean exploitData() {
        return exploitData;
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
     * @return the log receiving the progress of the scan
     */
    public ScanLog log() {
        return log;
    }

    public static final class Builder {
        private Path cacheDirectory;
        private int workers = DEFAULT_WORKERS;
        private Duration timeout = DEFAULT_TIMEOUT;
        private CpeScope cpeScope = CpeScope.REDHAT_BUILT;
        private String cpeOverride;
        private String suppressions;
        private boolean exploitData = true;
        private boolean nvdFallback;
        private String cpeMappings;
        private String nvdApiKey;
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

        public Builder workers(final int workers) {
            this.workers = workers;
            return this;
        }

        public Builder timeout(final Duration timeout) {
            this.timeout = Objects.requireNonNull(timeout, "timeout");
            return this;
        }

        public Builder cpeScope(final CpeScope cpeScope) {
            this.cpeScope = Objects.requireNonNull(cpeScope, "cpeScope");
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
         * @param exploitData whether to enrich the vulnerabilities found with the CISA KEV catalog and FIRST EPSS
         *        scores, {@code true} by default
         * @return this builder
         */
        public Builder exploitData(final boolean exploitData) {
            this.exploitData = exploitData;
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

        public Builder log(final ScanLog log) {
            this.log = Objects.requireNonNull(log, "log");
            return this;
        }

        public ScanOptions build() {
            return new ScanOptions(this);
        }
    }
}
