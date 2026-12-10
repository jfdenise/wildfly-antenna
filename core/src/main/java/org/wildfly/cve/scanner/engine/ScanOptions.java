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
    private final ScanLog log;

    private ScanOptions(final Builder builder) {
        this.cacheDirectory = builder.cacheDirectory;
        this.workers = builder.workers;
        this.timeout = builder.timeout;
        this.cpeScope = builder.cpeScope;
        this.cpeOverride = builder.cpeOverride;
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

        public Builder log(final ScanLog log) {
            this.log = Objects.requireNonNull(log, "log");
            return this;
        }

        public ScanOptions build() {
            return new ScanOptions(this);
        }
    }
}
