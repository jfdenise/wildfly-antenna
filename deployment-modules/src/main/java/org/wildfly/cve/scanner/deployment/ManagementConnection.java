/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.cve.scanner.deployment;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import javax.net.ssl.SSLContext;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.callback.NameCallback;
import javax.security.auth.callback.PasswordCallback;
import javax.security.auth.callback.UnsupportedCallbackException;
import javax.security.sasl.RealmCallback;

import org.jboss.as.controller.client.ModelControllerClient;
import org.jboss.as.controller.client.ModelControllerClientConfiguration;
import org.jboss.as.controller.client.OperationMessageHandler;
import org.jboss.dmr.ModelNode;

/**
 * A connection to the management interface of a running server, made as the WildFly CLI does: the controller client
 * over {@code remote+http} (or {@code remote+https}), the HTTP upgrade to the native management protocol.
 * <p>
 * On the same host no credentials are needed: the client uses the {@code JBOSS-LOCAL-USER} mechanism, which the server
 * offers by default and the client only uses for a local address. A remote server, or one without that mechanism, needs
 * a user and a password.
 * <ul>
 * <li>{@code https} is verified against the trust store of the JVM, the verification cannot be disabled.</li>
 * <li>{@code http} is only accepted for a loopback address, anything else would send the credentials and the answers
 * in clear text.</li>
 * </ul>
 */
public final class ManagementConnection implements ManagementExecutor, AutoCloseable {

    /** The management URL used when none is given. */
    public static final String DEFAULT_URL = "http://localhost:9990";

    private static final int HTTP_PORT = 9990;
    private static final int HTTPS_PORT = 9993;

    private final URI uri;
    private final ModelControllerClient client;
    private final int timeoutSeconds;

    private ManagementConnection(final URI uri, final ModelControllerClient client, final int timeoutSeconds) {
        this.uri = uri;
        this.client = client;
        this.timeoutSeconds = timeoutSeconds;
    }

    /**
     * @return the management URL, without path
     */
    public URI uri() {
        return uri;
    }

    /**
     * Connects to a server. The connection is lazy: the first operation fails if the server cannot be reached.
     *
     * @param url the management URL, {@code http(s)://host[:port]}, any path ({@code /management}) is ignored.
     *        {@code null} for {@link #DEFAULT_URL}
     * @param user the management user, {@code null} to rely on the local user mechanism
     * @param password the password of the user
     * @param timeoutSeconds the time to wait for the connection, and for the answer to each operation
     * @return the connection, to close
     * @throws ManagementException if the URL is invalid, or {@code http} is used for a host that is not loopback
     */
    public static ManagementConnection connect(final String url, final String user, final char[] password,
            final int timeoutSeconds) {
        final URI uri = parse(url == null || url.isBlank() ? DEFAULT_URL : url);
        final boolean secure = "https".equals(uri.getScheme());
        final ModelControllerClientConfiguration.Builder builder = new ModelControllerClientConfiguration.Builder()
                .setHostName(host(uri))
                .setPort(uri.getPort() > 0 ? uri.getPort() : secure ? HTTPS_PORT : HTTP_PORT)
                .setProtocol(secure ? "remote+https" : "remote+http")
                .setConnectionTimeout(timeoutSeconds * 1000);
        if (secure) {
            try {
                // The default context trusts what the trust store of the JVM trusts, nothing else
                builder.setSslContext(SSLContext.getDefault());
            } catch (NoSuchAlgorithmException e) {
                throw new ManagementException("No default TLS context: " + e.getMessage(), e);
            }
        }
        if (user != null && !user.isEmpty()) {
            builder.setHandler(new Credentials(user, password));
        }
        return new ManagementConnection(uri, ModelControllerClient.Factory.create(builder.build()),
                timeoutSeconds);
    }

    /**
     * Validates a management URL.
     *
     * @param url the URL
     * @return the URL, without path
     * @throws ManagementException if it is not {@code http(s)://host[:port]}, or is {@code http} for a host that is not
     *         loopback
     */
    static URI parse(final String url) {
        final URI uri;
        try {
            uri = new URI(url.trim());
        } catch (URISyntaxException e) {
            throw new ManagementException("Invalid management URL " + url + ": " + e.getReason());
        }
        final String scheme = uri.getScheme() == null ? null : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            throw new ManagementException("Invalid management URL " + url + ": the scheme must be http or https");
        }
        if (uri.getHost() == null) {
            throw new ManagementException("Invalid management URL " + url + ": no host");
        }
        if (uri.getUserInfo() != null) {
            // A password in a URL ends in the history and in the logs
            throw new ManagementException("Invalid management URL: credentials are not accepted in the URL");
        }
        if ("http".equals(scheme) && !isLoopback(host(uri))) {
            throw new ManagementException("http is only accepted for a loopback address, use https for " + host(uri));
        }
        try {
            return new URI(scheme, null, uri.getHost(), uri.getPort(), null, null, null);
        } catch (URISyntaxException e) {
            throw new ManagementException("Invalid management URL " + url + ": " + e.getReason());
        }
    }

    @Override
    public ModelNode execute(final ModelNode operation) {
        final CompletableFuture<ModelNode> answer;
        try {
            answer = client.executeAsync(operation, OperationMessageHandler.DISCARD);
        } catch (RuntimeException e) {
            // The client throws, instead of failing the future, when it cannot connect
            throw unreachable(e);
        }
        try {
            return answer.get(timeoutSeconds, TimeUnit.SECONDS);
        } catch (TimeoutException e) {
            answer.cancel(true);
            throw new ManagementException("The management interface at " + uri + " did not answer within "
                    + timeoutSeconds + " seconds");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ManagementException("Interrupted while waiting for " + uri, e);
        } catch (ExecutionException e) {
            throw unreachable(e.getCause() == null ? e : e.getCause());
        }
    }

    private ManagementException unreachable(final Throwable cause) {
        // The message of the root cause tells why (WFLYPRT0053 ...), the wrappers only repeat it
        Throwable root = cause;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        return new ManagementException("Cannot reach the management interface at " + uri + ": " + root.getMessage(),
                cause);
    }

    @Override
    public void close() {
        try {
            client.close();
        } catch (IOException e) {
            // Nothing more to do with a client that does not close
        }
    }

    private static String host(final URI uri) {
        final String host = uri.getHost();
        return host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
    }

    private static boolean isLoopback(final String host) {
        if ("localhost".equalsIgnoreCase(host)) {
            return true;
        }
        // Only literal addresses: a name would be resolved, and the answer could be changed
        if (!host.matches("[0-9.]+") && !host.contains(":")) {
            return false;
        }
        try {
            return InetAddress.getByName(host).isLoopbackAddress();
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * Answers the callbacks of the SASL mechanisms with the user and the password, and never prompts.
     */
    private static final class Credentials implements CallbackHandler {

        private final String user;
        private final char[] password;

        Credentials(final String user, final char[] password) {
            this.user = user;
            this.password = password == null ? new char[0] : Arrays.copyOf(password, password.length);
        }

        @Override
        public void handle(final Callback[] callbacks) throws IOException, UnsupportedCallbackException {
            for (Callback callback : callbacks) {
                if (callback instanceof NameCallback name) {
                    name.setName(user);
                } else if (callback instanceof PasswordCallback pwd) {
                    pwd.setPassword(password);
                } else if (callback instanceof RealmCallback realm) {
                    realm.setText(realm.getDefaultText());
                } else {
                    throw new UnsupportedCallbackException(callback);
                }
            }
        }
    }
}
