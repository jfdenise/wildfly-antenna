/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.redhat;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.wildfly.cve.scanner.model.ProductCpe;

class VexFixedVersionTest {

    private static final String DOCUMENT = "{\"product_tree\":{\"branches\":[{\"product\":{\"product_id\":\"eap-8.1.z\","
            + "\"product_identification_helper\":{\"cpe\":\"cpe:/a:redhat:jboss_enterprise_application_platform:8.1\"}}}]},"
            + "\"vulnerabilities\":[{\"product_status\":{\"fixed\":["
            + "\"eap-8.1.z:jackson-databind-0:2.18.9.redhat-00003\","
            + "\"eap-8.1.z:jackson-databind-0:2.18.11.redhat-00001\","
            + "\"eap-8.1.z::el9:eap8-activemq-artemis/eap8-activemq-artemis-0:2.40.0-8.redhat_00024.1.el9eap\"]}}]}";

    private static VexDocument parse() throws Exception {
        final JsonNode node = new ObjectMapper().readTree(DOCUMENT);
        return VexParser.parse("CVE-2026-54512", node);
    }

    @Test
    void readsTheFixedVersionOfMavenArtifactsOnly() throws Exception {
        final List<VexEntry> entries = parse().entries();

        assertThat(entries).extracting(VexEntry::fixedVersion).containsExactly("2.18.9.redhat-00003",
                "2.18.11.redhat-00001", null);
    }

    @Test
    void selectsTheFixNewerThanTheComponentOrElseTheLatest() throws Exception {
        final VexAssessment assessment = VexAssessment.of(parse().entriesFor(eap("8.1"), "jackson-databind"));

        assertThat(assessment.fixedVersionFor("2.18.5.redhat-00001")).isEqualTo("2.18.9.redhat-00003");
        assertThat(assessment.fixedVersionFor("2.18.9.redhat-00003")).isEqualTo("2.18.11.redhat-00001");
        // Already fixed (backport), the latest fix is reported
        assertThat(assessment.fixedVersionFor("2.18.11.redhat-00001")).isEqualTo("2.18.11.redhat-00001");
    }

    @Test
    void onlyAppliesTheEntriesOfTheStreamOfTheProduct() throws Exception {
        final VexDocument vex = parse();

        assertThat(vex.tracksProduct(eap("8.1"))).isTrue();
        assertThat(vex.entriesFor(eap("8.1"), "jackson-databind")).hasSize(2);
        assertThat(vex.tracksProduct(eap("8.0"))).isFalse();
        assertThat(vex.entriesFor(eap("8.0"), "jackson-databind")).isEmpty();
        // 8.1 is not a prefix of 8.10
        assertThat(vex.tracksProduct(eap("8.10"))).isFalse();
    }

    @Test
    void matchesThePlatformVariantsAndTheBareMajorVersion() {
        final ProductCpe product = eap("8.1");

        assertThat(product.matches("cpe:/a:redhat:jboss_enterprise_application_platform:8.1")).isTrue();
        assertThat(product.matches("cpe:/a:redhat:jboss_enterprise_application_platform:8.1::el9")).isTrue();
        assertThat(product.matches("cpe:/a:redhat:jboss_enterprise_application_platform:8")).isTrue();
        assertThat(product.matches("cpe:/a:redhat:jboss_enterprise_application_platform:8.0")).isFalse();
        assertThat(product.matches("cpe:/a:redhat:jboss_enterprise_application_platform:8.10")).isFalse();
        assertThat(product.matches("cpe:/a:redhat:jboss_enterprise_application_platform:7.4")).isFalse();
        assertThat(product.matches("cpe:/a:redhat:jboss_enterprise_application_platform_els:8.1")).isFalse();
    }

    @Test
    void aProductWithoutMinorVersionMatchesEveryStreamOfTheMajorVersion() {
        final ProductCpe product = ProductCpe.of("cpe:/a:redhat:jboss_enterprise_application_platform:8", "EAP", null);

        assertThat(product.matches("cpe:/a:redhat:jboss_enterprise_application_platform:8.0")).isTrue();
        assertThat(product.matches("cpe:/a:redhat:jboss_enterprise_application_platform:8.1::el9")).isTrue();
        assertThat(product.matches("cpe:/a:redhat:jboss_enterprise_application_platform:7.4")).isFalse();
    }

    private static ProductCpe eap(final String version) {
        return ProductCpe.of("cpe:/a:redhat:jboss_enterprise_application_platform:" + version, "EAP", null);
    }
}
