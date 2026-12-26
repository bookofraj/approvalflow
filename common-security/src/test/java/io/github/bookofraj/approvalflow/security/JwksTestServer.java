package io.github.bookofraj.approvalflow.security;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** Stands in for auth-service's JWKS endpoint. The gateway and the services use it in their tests too. */
public class JwksTestServer {

    private final HttpServer server;
    private final AtomicInteger requests = new AtomicInteger();
    private volatile String body;
    private volatile int status = 200;

    public JwksTestServer(KeyPair... keyPairs) {
        publish(keyPairs);
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        server.createContext("/", exchange -> {
            requests.incrementAndGet();
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
    }

    public URI url() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/.well-known/jwks.json");
    }

    void publish(KeyPair... keyPairs) {
        List<RSAPublicKey> keys = Stream.of(keyPairs).map(pair -> (RSAPublicKey) pair.getPublic()).toList();
        body = RsaKeys.toJwks(keys).get("keys") instanceof List<?> jwks
                ? jwks.stream().map(JwksTestServer::toJson).collect(Collectors.joining(",", "{\"keys\":[", "]}"))
                : "";
    }

    void respondWith(int status) {
        this.status = status;
    }

    int requests() {
        return requests.get();
    }

    private static String toJson(Object jwk) {
        return ((Map<?, ?>) jwk).entrySet().stream()
                .map(entry -> "\"" + entry.getKey() + "\":\"" + entry.getValue() + "\"")
                .collect(Collectors.joining(",", "{", "}"));
    }
}
