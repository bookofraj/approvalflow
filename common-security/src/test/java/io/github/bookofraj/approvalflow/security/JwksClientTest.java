package io.github.bookofraj.approvalflow.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** Tests {@link JwksClient} through a {@link JwtVerifier}, against a real HTTP server. */
class JwksClientTest {

    private static final KeyPair OLD_KEY = RsaKeys.generate();
    private static final KeyPair NEW_KEY = RsaKeys.generate();
    private static final AuthUser ALICE =
            new AuthUser(4L, "alice@approvalflow.dev", "Alice", 3L, Set.of("EMPLOYEE"), Set.of());

    private final MutableClock clock = new MutableClock(Instant.parse("2026-01-15T10:00:00Z"));
    private final JwksTestServer server = new JwksTestServer(OLD_KEY);
    private final JwtVerifier verifier = new JwtVerifier(new JwksClient(server.url(), clock), clock);

    @Test
    void fetchesKeysOnceAndCachesThem() {
        assertAccepted(tokenFrom(OLD_KEY));
        assertAccepted(tokenFrom(OLD_KEY));

        assertThat(server.requests()).isEqualTo(1);
    }

    @Test
    void simultaneousRequestsShareOneFetch() {
        String token = tokenFrom(OLD_KEY);

        CompletableFuture<?>[] results = IntStream.range(0, 20)
                .mapToObj(i -> verifier.verifyAccessTokenAsync(token))
                .toArray(CompletableFuture[]::new);
        CompletableFuture.allOf(results).join();

        assertThat(server.requests()).isEqualTo(1);
    }

    @Test
    void picksUpANewKeyWhileTheOldOneStillWorks() {
        assertAccepted(tokenFrom(OLD_KEY));
        server.publish(NEW_KEY, OLD_KEY);
        clock.advance(JwksClient.MIN_FETCH_INTERVAL.plusSeconds(1));

        assertAccepted(tokenFrom(NEW_KEY));
        assertAccepted(tokenFrom(OLD_KEY));
        assertThat(server.requests()).isEqualTo(2);
    }

    @Test
    void madeUpKeysCannotCauseAFloodOfFetches() {
        assertAccepted(tokenFrom(OLD_KEY));

        for (int i = 0; i < 5; i++) {
            assertInvalid(tokenFrom(NEW_KEY));
        }
        assertThat(server.requests()).isEqualTo(1);

        clock.advance(JwksClient.MIN_FETCH_INTERVAL.plusSeconds(1));
        for (int i = 0; i < 5; i++) {
            assertInvalid(tokenFrom(NEW_KEY));
        }
        assertThat(server.requests()).isEqualTo(2);
    }

    @Test
    void dropsAWithdrawnKeyOnceTheCacheIsTooOld() {
        assertAccepted(tokenFrom(OLD_KEY));
        server.publish(NEW_KEY);

        assertAccepted(tokenFrom(OLD_KEY));
        clock.advance(JwksClient.MAX_AGE.plusSeconds(1));

        assertInvalid(tokenFrom(OLD_KEY));
    }

    @Test
    void keepsUsingCachedKeysWhileTheServerIsDown() {
        assertAccepted(tokenFrom(OLD_KEY));
        server.respondWith(500);
        clock.advance(JwksClient.MAX_AGE.plusSeconds(1));

        assertAccepted(tokenFrom(OLD_KEY));
        assertAccepted(tokenFrom(OLD_KEY));
        assertThat(server.requests()).isEqualTo(2);
        // It may be signed with a new key that couldn't be fetched, so it isn't called invalid.
        assertUnavailable(tokenFrom(NEW_KEY));
    }

    @Test
    void recoversWhenTheServerComesBack() {
        server.respondWith(500);
        assertUnavailable(tokenFrom(OLD_KEY));

        server.respondWith(200);
        clock.advance(JwksClient.MIN_FETCH_INTERVAL.plusSeconds(1));

        assertAccepted(tokenFrom(OLD_KEY));
    }

    private String tokenFrom(KeyPair keyPair) {
        return new JwtIssuer(keyPair, Duration.ofMinutes(15), clock).issueAccessToken(ALICE);
    }

    private void assertAccepted(String token) {
        assertThat(verifier.verifyAccessToken(token).user()).isEqualTo(ALICE);
    }

    private void assertInvalid(String token) {
        assertThatExceptionOfType(InvalidTokenException.class).isThrownBy(() -> verifier.verifyAccessToken(token));
    }

    private void assertUnavailable(String token) {
        assertThatExceptionOfType(KeysUnavailableException.class).isThrownBy(() -> verifier.verifyAccessToken(token));
    }
}
