/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.sbom;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Metadata;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.wildfly.cve.scanner.ScanLog;
import org.wildfly.cve.scanner.model.Owner;
import org.wildfly.cve.scanner.model.SbomComponent;

class DeploymentSbomTest {

    private static final String HASH = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12";

    @TempDir
    Path installation;

    private final List<String> warnings = new ArrayList<>();

    private final ScanLog log = new ScanLog() {
        @Override
        public void info(final String message) {
        }

        @Override
        public void warn(final String message) {
            warnings.add(message);
        }

        @Override
        public void debug(final String message) {
        }
    };

    private static byte[] pomProperties(final String group, final String artifact, final String version) {
        return ("groupId=" + group + "\nartifactId=" + artifact + "\nversion=" + version + "\n")
                .getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] zip(final Map<String, byte[]> entries) throws IOException {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                zip.putNextEntry(new ZipEntry(entry.getKey()));
                zip.write(entry.getValue());
                zip.closeEntry();
            }
        }
        return bytes.toByteArray();
    }

    private static byte[] jar(final String group, final String artifact, final String version) throws IOException {
        return zip(Map.of("META-INF/maven/" + group + "/" + artifact + "/pom.properties",
                pomProperties(group, artifact, version)));
    }

    private static byte[] war() throws IOException {
        final Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("META-INF/maven/org.acme/shop/pom.properties", pomProperties("org.acme", "shop", "1.2"));
        entries.put("WEB-INF/lib/commons-text-1.9.jar", jar("org.apache.commons", "commons-text", "1.9"));
        entries.put("WEB-INF/lib/no-descriptor.jar", zip(Map.of("a.class", new byte[] { 1 })));
        return zip(entries);
    }

    private Path write(final String relative, final byte[] content) throws IOException {
        final Path file = installation.resolve(relative);
        Files.createDirectories(file.getParent());
        return Files.write(file, content);
    }

    private static Bom serverBom() {
        final Bom bom = new Bom();
        final Metadata metadata = new Metadata();
        final Component root = new Component();
        root.setName("WildFly");
        metadata.setComponent(root);
        bom.setMetadata(metadata);
        final Component server = new Component();
        server.setType(Component.Type.LIBRARY);
        server.setGroup("org.jboss");
        server.setName("server-lib");
        server.setVersion("1.0");
        server.setBomRef("pkg:maven/org.jboss/server-lib@1.0");
        bom.addComponent(server);
        return bom;
    }

    @Test
    void installationWithoutDeploymentsIsUnchanged() {
        final Bom bom = serverBom();
        assertThat(DeploymentSbom.addDeployments(bom, installation, log)).isZero();
        assertThat(bom.getComponents()).hasSize(1);
    }

    @Test
    void librariesOfADeploymentAreOwnedByTheApplication() throws IOException {
        write("standalone/deployments/shop.war", war());
        write("standalone/deployments/shop.war.deployed", new byte[0]);
        final Bom bom = serverBom();

        assertThat(DeploymentSbom.addDeployments(bom, installation, log)).isEqualTo(1);

        final List<SbomComponent> components = SbomReader.read(bom).components();
        final SbomComponent text = components.stream().filter(c -> c.name().equals("commons-text")).findFirst()
                .orElseThrow();
        assertThat(text.version()).isEqualTo("1.9");
        assertThat(text.purl()).startsWith("pkg:maven/org.apache.commons/commons-text@1.9");
        assertThat(text.owner()).isEqualTo(Owner.application("shop.war"));
        assertThat(text.location()).isEqualTo("shop.war!/WEB-INF/lib/commons-text-1.9.jar");
        assertThat(components.stream().filter(c -> c.name().equals("server-lib")).findFirst().orElseThrow().owner())
                .isEqualTo(Owner.UNKNOWN);
    }

    @Test
    void jarsWithoutMavenDescriptorAreReported() throws IOException {
        write("standalone/deployments/shop.war", war());
        DeploymentSbom.addDeployments(serverBom(), installation, log);
        assertThat(warnings).hasSize(1);
        assertThat(warnings.get(0)).contains("1 jars have no Maven descriptor")
                .contains("shop.war!/WEB-INF/lib/no-descriptor.jar");
    }

    @Test
    void deploymentOfTheContentRepositoryIsNamedByTheConfiguration() throws IOException {
        write("standalone/data/content/ab/12cd34ef56ab12cd34ef56ab12cd34ef56ab12/content", war());
        write("standalone/configuration/standalone.xml", ("<server xmlns=\"urn:jboss:domain:20.0\"><deployments>"
                + "<deployment name=\"managed.war\" runtime-name=\"managed.war\"><content sha1=\"" + HASH
                + "\"/></deployment></deployments></server>").getBytes(StandardCharsets.UTF_8));
        // Not a deployment: the file of an overlay
        write("standalone/data/content/cd/ef/content", "text".getBytes(StandardCharsets.UTF_8));

        final Bom bom = serverBom();
        assertThat(DeploymentSbom.addDeployments(bom, installation, log)).isEqualTo(1);
        final List<SbomComponent> components = SbomReader.read(bom).components();
        assertThat(components).filteredOn(c -> c.name().equals("commons-text")).singleElement()
                .extracting(SbomComponent::owner).isEqualTo(Owner.application("managed.war"));
    }

    @Test
    void shadedJarListsTheLibrariesItBundles() throws IOException {
        final Map<String, byte[]> shaded = new LinkedHashMap<>();
        shaded.put("META-INF/maven/org.acme/fat/pom.properties", pomProperties("org.acme", "fat", "2.0"));
        shaded.put("META-INF/maven/com.google.code.gson/gson/pom.properties",
                pomProperties("com.google.code.gson", "gson", "2.8.0"));
        final Map<String, byte[]> war = new LinkedHashMap<>();
        war.put("WEB-INF/lib/fat-2.0.jar", zip(shaded));
        write("standalone/deployments/shop.war", zip(war));

        final List<SbomComponent> components = SbomReader.read(addTo(serverBom())).components();

        // The libraries are nested in their deployment, the ones a jar bundles in the jar
        assertThat(components).filteredOn(c -> c.name().equals("fat")).singleElement()
                .satisfies(c -> assertThat(c.shadedIn()).isEqualTo("shop.war"));
        assertThat(components).filteredOn(c -> c.name().equals("gson")).singleElement().satisfies(c -> {
            assertThat(c.shadedIn()).isEqualTo("org.acme:fat");
            assertThat(c.owner()).isEqualTo(Owner.application("shop.war"));
        });
    }

    @Test
    void explodedDeploymentIsScanned() throws IOException {
        write("standalone/deployments/shop.war/WEB-INF/lib/commons-text-1.9.jar",
                jar("org.apache.commons", "commons-text", "1.9"));
        write("standalone/deployments/shop.war/META-INF/maven/org.acme/shop/pom.properties",
                pomProperties("org.acme", "shop", "1.2"));

        final List<SbomComponent> components = SbomReader.read(addTo(serverBom())).components();

        assertThat(components).extracting(SbomComponent::name).contains("shop.war", "commons-text");
    }

    private Bom addTo(final Bom bom) {
        DeploymentSbom.addDeployments(bom, installation, log);
        return bom;
    }
}
