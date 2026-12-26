package io.github.bookofraj.approvalflow.security;

import io.jsonwebtoken.security.Jwk;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.RsaPublicJwk;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Fetches auth-service's public keys and caches them.
 *
 * <p>Keys are fetched again when they are older than {@link #MAX_AGE}, or earlier when a token names an
 * unknown one, because a new key may have been published. Anyone can make up key ids, so fetches are at
 * least {@link #MIN_FETCH_INTERVAL} apart. If a fetch fails, the keys fetched before stay in use.
 */
public class JwksClient implements PublicKeySource {

    static final Duration MAX_AGE = Duration.ofMinutes(5);
    static final Duration MIN_FETCH_INTERVAL = Duration.ofSeconds(10);

    private static final Logger log = LoggerFactory.getLogger(JwksClient.class);
    private static final Duration TIMEOUT = Duration.ofSeconds(2);

    private final HttpRequest request;
    private final Clock clock;
    private final HttpClient http = HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(TIMEOUT)
            .build();

    // All guarded by this
    private Map<String, PublicKey> keys = Map.of();
    private Instant fetchedAt = Instant.MIN;
    private Instant lastAttemptAt = Instant.MIN;
    private boolean lastAttemptFailed;
    private CompletableFuture<Void> latestFetch = CompletableFuture.completedFuture(null);

    public JwksClient(URI jwksUrl, Clock clock) {
        this.request = HttpRequest.newBuilder(jwksUrl).timeout(TIMEOUT).build();
        this.clock = clock;
    }

    @Override
    public synchronized Optional<PublicKey> findCached(String keyId) {
        boolean stale = isOlderThan(fetchedAt, MAX_AGE);
        return stale ? Optional.empty() : Optional.ofNullable(keys.get(keyId));
    }

    @Override
    public CompletableFuture<Optional<PublicKey>> find(String keyId) {
        return fetchUnlessRecent().thenApply(fetched -> lookUp(keyId));
    }

    private synchronized Optional<PublicKey> lookUp(String keyId) {
        PublicKey key = keys.get(keyId);
        if (key == null && lastAttemptFailed) {
            throw new KeysUnavailableException("The public keys of auth-service could not be fetched");
        }
        return Optional.ofNullable(key);
    }

    /** Requests that need keys at the same moment share one fetch. */
    private synchronized CompletableFuture<Void> fetchUnlessRecent() {
        if (latestFetch.isDone() && isOlderThan(lastAttemptAt, MIN_FETCH_INTERVAL)) {
            lastAttemptAt = clock.instant();
            latestFetch = http.sendAsync(request, BodyHandlers.ofString())
                    .thenApply(JwksClient::parse)
                    .handle((fetchedKeys, error) -> {
                        store(fetchedKeys, error);
                        return null;
                    });
        }
        return latestFetch;
    }

    private synchronized void store(Map<String, PublicKey> fetchedKeys, Throwable error) {
        lastAttemptFailed = error != null;
        if (error != null) {
            log.warn("Could not fetch public keys from {}, keeping {} known keys", request.uri(), keys.size(), error);
            return;
        }
        keys = fetchedKeys;
        fetchedAt = clock.instant();
    }

    private boolean isOlderThan(Instant time, Duration age) {
        return time.isBefore(clock.instant().minus(age));
    }

    private static Map<String, PublicKey> parse(HttpResponse<String> response) {
        if (response.statusCode() != 200) {
            throw new IllegalStateException("Expected status 200 but got " + response.statusCode());
        }
        Map<String, PublicKey> keys = new HashMap<>();
        for (Jwk<?> jwk : Jwks.setParser().build().parse(response.body()).getKeys()) {
            if (jwk instanceof RsaPublicJwk rsaKey && rsaKey.getId() != null) {
                keys.put(rsaKey.getId(), rsaKey.toKey());
            }
        }
        return Map.copyOf(keys);
    }
}
