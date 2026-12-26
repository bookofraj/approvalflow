package io.github.bookofraj.approvalflow.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.IncorrectClaimException;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

/** Tests {@link JwtIssuer} and {@link JwtVerifier} together. */
class JwtTest {

    private static final KeyPair KEY_PAIR = RsaKeys.generate();
    private static final KeyPair OTHER_KEY_PAIR = RsaKeys.generate();
    private static final String KEY_ID = RsaKeys.keyId((RSAPublicKey) KEY_PAIR.getPublic());
    private static final Duration TTL = Duration.ofMinutes(15);
    private static final Instant NOW = Instant.parse("2026-01-15T10:00:00Z");

    private static final AuthUser ALICE = new AuthUser(
            4L, "alice@approvalflow.dev", "Alice", 3L,
            Set.of("EMPLOYEE"), Set.of("EXPENSE_CREATE", "EXPENSE_VIEW_OWN"));

    private final OneKey keys = new OneKey();
    private final JwtIssuer issuer = new JwtIssuer(KEY_PAIR, TTL, Clock.fixed(NOW, ZoneOffset.UTC));
    private final JwtVerifier verifier = verifierAt(NOW);

    @Test
    void roundTripKeepsEveryClaim() {
        VerifiedToken verified = verifier.verifyAccessToken(issuer.issueAccessToken(ALICE));

        assertThat(verified.user()).isEqualTo(ALICE);
        assertThat(verified.tokenId()).isNotBlank();
        assertThat(verified.expiresAt()).isEqualTo(NOW.plus(TTL));
    }

    @Test
    void roundTripSupportsUserWithoutManager() {
        AuthUser admin = new AuthUser(
                1L, "admin@approvalflow.dev", "Admin", null, Set.of("ADMIN"), Set.of("USER_READ"));

        VerifiedToken verified = verifier.verifyAccessToken(issuer.issueAccessToken(admin));

        assertThat(verified.user()).isEqualTo(admin);
    }

    @Test
    void everyTokenGetsItsOwnId() {
        String first = verifier.verifyAccessToken(issuer.issueAccessToken(ALICE)).tokenId();
        String second = verifier.verifyAccessToken(issuer.issueAccessToken(ALICE)).tokenId();

        assertThat(first).isNotEqualTo(second);
    }

    @Test
    void headerNamesTheAlgorithmAndKey() {
        String token = issuer.issueAccessToken(ALICE);

        assertThat(decode(token.split("\\.")[0]))
                .contains("\"alg\":\"RS256\"")
                .contains("\"kid\":\"" + KEY_ID + "\"");
    }

    @Test
    void rejectsTamperedPayload() {
        String[] parts = issuer.issueAccessToken(ALICE).split("\\.");
        String forgedPayload = decode(parts[1]).replace("EMPLOYEE", "ADMIN");
        String forged = parts[0] + "." + encode(forgedPayload) + "." + parts[2];

        assertRejected(forged, SignatureException.class);
    }

    @Test
    void rejectsTokenSignedWithAnUnknownKey() {
        JwtIssuer other = new JwtIssuer(OTHER_KEY_PAIR, TTL, Clock.fixed(NOW, ZoneOffset.UTC));

        assertRejected(other.issueAccessToken(ALICE), UnsupportedJwtException.class);
    }

    @Test
    void rejectsTokenThatOnlyClaimsToUseAKnownKey() {
        String forged = validClaims().signWith(OTHER_KEY_PAIR.getPrivate(), Jwts.SIG.RS256).compact();

        assertRejected(forged, SignatureException.class);
    }

    /** Works against verifiers that let the token choose the algorithm: the public key isn't a secret. */
    @Test
    void rejectsHs256TokenSignedWithThePublicKey() {
        String forged = validClaims()
                .signWith(Keys.hmacShaKeyFor(KEY_PAIR.getPublic().getEncoded()), Jwts.SIG.HS256)
                .compact();

        assertAlgorithmRejected(forged, "HS256");
    }

    @Test
    void rejectsOtherAlgorithmEvenWithTheRightKey() {
        assertThat(verifier.verifyAccessToken(sign(validClaims())).user()).isEqualTo(ALICE);

        assertAlgorithmRejected(validClaims().signWith(KEY_PAIR.getPrivate(), Jwts.SIG.PS256).compact(), "PS256");
    }

    @Test
    void rejectsUnsignedToken() {
        assertRejected(validClaims().compact(), UnsupportedJwtException.class);
    }

    @Test
    void rejectsTokenWithoutAKeyId() {
        assertRejected(sign(validClaims().header().keyId(null).and()), UnsupportedJwtException.class);
    }

    @Test
    void looksUpOnlyKeysThatCouldBeValid() {
        verifier.verifyAccessToken(sign(validClaims()));
        rejectsHs256TokenSignedWithThePublicKey();
        rejectsUnsignedToken();
        assertThat(keys.lookups).hasValue(0);

        rejectsTokenSignedWithAnUnknownKey();
        assertThat(keys.lookups).hasValue(1);
    }

    @Test
    void acceptsTokenUntilItExpires() {
        String token = issuer.issueAccessToken(ALICE);

        assertThat(verifierAt(NOW.plus(TTL).minusSeconds(1)).verifyAccessToken(token).user()).isEqualTo(ALICE);
        assertRejected(verifierAt(NOW.plus(TTL).plusSeconds(1)), token, ExpiredJwtException.class);
    }

    @Test
    void rejectsTokenOfAnotherType() {
        assertRejected(sign(validClaims().claim("typ", "refresh")), IncorrectClaimException.class);
    }

    @Test
    void rejectsTokenFromAnotherIssuer() {
        assertRejected(sign(validClaims().issuer("someone-else")), IncorrectClaimException.class);
    }

    @Test
    void rejectsSignedTokenWithUnusableClaims() {
        assertRejected(sign(validClaims().subject("not-a-number")), NumberFormatException.class);
        assertRejected(sign(validClaims().claim("roles", null)), MalformedJwtException.class);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "not-a-jwt", "a.b.c"})
    void rejectsMalformedToken(String token) {
        assertRejected(token, RuntimeException.class);
    }

    private JwtVerifier verifierAt(Instant instant) {
        return new JwtVerifier(keys, Clock.fixed(instant, ZoneOffset.UTC));
    }

    /** A builder holding the claims of a valid token for Alice; tests override one part and sign it. */
    private static JwtBuilder validClaims() {
        return Jwts.builder()
                .header().keyId(KEY_ID).and()
                .issuer("approvalflow-auth")
                .subject("4")
                .id("test-token")
                .expiration(Date.from(NOW.plus(TTL)))
                .claim("typ", "access")
                .claim("email", ALICE.email())
                .claim("name", ALICE.name())
                .claim("mgr", ALICE.managerId())
                .claim("roles", List.copyOf(ALICE.roles()))
                .claim("perms", List.copyOf(ALICE.permissions()));
    }

    private static String sign(JwtBuilder token) {
        return token.signWith(KEY_PAIR.getPrivate(), Jwts.SIG.RS256).compact();
    }

    private void assertAlgorithmRejected(String token, String algorithm) {
        assertThatExceptionOfType(InvalidTokenException.class)
                .isThrownBy(() -> verifier.verifyAccessToken(token))
                .havingCause()
                .withMessageContaining("Unsupported signature algorithm '" + algorithm + "'");
    }

    private void assertRejected(String token, Class<? extends Throwable> cause) {
        assertRejected(verifier, token, cause);
    }

    private static void assertRejected(JwtVerifier verifier, String token, Class<? extends Throwable> cause) {
        assertThatExceptionOfType(InvalidTokenException.class)
                .isThrownBy(() -> verifier.verifyAccessToken(token))
                .withCauseInstanceOf(cause);
    }

    private static String decode(String part) {
        return new String(Base64.getUrlDecoder().decode(part), StandardCharsets.UTF_8);
    }

    private static String encode(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    /** Knows only {@link #KEY_PAIR}, and counts how often it is asked to fetch another key. */
    private static class OneKey implements PublicKeySource {

        private final AtomicInteger lookups = new AtomicInteger();

        @Override
        public Optional<PublicKey> findCached(String keyId) {
            return keyId.equals(KEY_ID) ? Optional.of(KEY_PAIR.getPublic()) : Optional.empty();
        }

        @Override
        public CompletableFuture<Optional<PublicKey>> find(String keyId) {
            lookups.incrementAndGet();
            return CompletableFuture.completedFuture(findCached(keyId));
        }
    }
}
