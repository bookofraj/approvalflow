package io.github.bookofraj.approvalflow.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.IncorrectClaimException;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Set;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class JwtServiceTest {

    // 64 bytes: long enough for HS512, so the tests prove that HS256 is enforced.
    private static final String SECRET = "0123456789abcdef".repeat(4);
    private static final SecretKey KEY = Keys.hmacShaKeyFor(SECRET.getBytes(StandardCharsets.UTF_8));
    private static final Duration TTL = Duration.ofMinutes(15);
    private static final Instant NOW = Instant.parse("2026-01-15T10:00:00Z");

    private static final AuthUser ALICE = new AuthUser(
            4L, "alice@approvalflow.dev", "Alice", 3L,
            Set.of("EMPLOYEE"), Set.of("EXPENSE_CREATE", "EXPENSE_VIEW_OWN"));

    private final JwtService jwtService = serviceAt(NOW);

    @Test
    void roundTripKeepsEveryClaim() {
        VerifiedToken verified = jwtService.verifyAccessToken(jwtService.issueAccessToken(ALICE));

        assertThat(verified.user()).isEqualTo(ALICE);
        assertThat(verified.tokenId()).isNotBlank();
        assertThat(verified.expiresAt()).isEqualTo(NOW.plus(TTL));
    }

    @Test
    void roundTripSupportsUserWithoutManager() {
        AuthUser admin = new AuthUser(
                1L, "admin@approvalflow.dev", "Admin", null, Set.of("ADMIN"), Set.of("USER_READ"));

        VerifiedToken verified = jwtService.verifyAccessToken(jwtService.issueAccessToken(admin));

        assertThat(verified.user()).isEqualTo(admin);
    }

    @Test
    void everyTokenGetsItsOwnId() {
        String first = jwtService.verifyAccessToken(jwtService.issueAccessToken(ALICE)).tokenId();
        String second = jwtService.verifyAccessToken(jwtService.issueAccessToken(ALICE)).tokenId();

        assertThat(first).isNotEqualTo(second);
    }

    @Test
    void signsWithHs256EvenWhenTheSecretIsLonger() {
        String token = jwtService.issueAccessToken(ALICE);

        assertThat(decode(token.split("\\.")[0])).contains("\"alg\":\"HS256\"");
    }

    @Test
    void rejectsTamperedPayload() {
        String[] parts = jwtService.issueAccessToken(ALICE).split("\\.");
        String forgedPayload = decode(parts[1]).replace("EMPLOYEE", "ADMIN");
        String forged = parts[0] + "." + encode(forgedPayload) + "." + parts[2];

        assertRejected(forged, SignatureException.class);
    }

    @Test
    void rejectsTokenSignedWithAnotherSecret() {
        JwtService other = new JwtService("another-secret-that-is-32-bytes-long", TTL, Clock.fixed(NOW, ZoneOffset.UTC));

        assertRejected(other.issueAccessToken(ALICE), SignatureException.class);
    }

    @Test
    void acceptsTokenUntilItExpires() {
        String token = jwtService.issueAccessToken(ALICE);

        assertThat(serviceAt(NOW.plus(TTL).minusSeconds(1)).verifyAccessToken(token).user()).isEqualTo(ALICE);
        assertRejected(serviceAt(NOW.plus(TTL).plusSeconds(1)), token, ExpiredJwtException.class);
    }

    @Test
    void rejectsTokenOfAnotherType() {
        String refreshToken = validClaims().claim("typ", "refresh").signWith(KEY, Jwts.SIG.HS256).compact();

        assertRejected(refreshToken, IncorrectClaimException.class);
    }

    @Test
    void rejectsTokenFromAnotherIssuer() {
        String token = validClaims().issuer("someone-else").signWith(KEY, Jwts.SIG.HS256).compact();

        assertRejected(token, IncorrectClaimException.class);
    }

    @Test
    void rejectsUnsignedToken() {
        assertRejected(validClaims().compact(), UnsupportedJwtException.class);
    }

    @Test
    void rejectsOtherAlgorithmEvenWithTheRightKey() {
        assertThat(jwtService.verifyAccessToken(validClaims().signWith(KEY, Jwts.SIG.HS256).compact()).user())
                .isEqualTo(ALICE);

        String hs512Token = validClaims().signWith(KEY, Jwts.SIG.HS512).compact();
        assertThatExceptionOfType(InvalidTokenException.class)
                .isThrownBy(() -> jwtService.verifyAccessToken(hs512Token))
                .havingCause()
                .withMessageContaining("Unsupported signature algorithm 'HS512'");
    }

    @Test
    void rejectsSignedTokenWithUnusableClaims() {
        String badSubject = validClaims().subject("not-a-number").signWith(KEY, Jwts.SIG.HS256).compact();
        String noRoles = validClaims().claim("roles", null).signWith(KEY, Jwts.SIG.HS256).compact();

        assertRejected(badSubject, NumberFormatException.class);
        assertRejected(noRoles, MalformedJwtException.class);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "not-a-jwt", "a.b.c"})
    void rejectsMalformedToken(String token) {
        assertRejected(token, RuntimeException.class);
    }

    @Test
    void refusesSecretShorterThan32Bytes() {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new JwtService("x".repeat(31), TTL, Clock.systemUTC()))
                .withMessageContaining("at least 32 bytes");
    }

    private static JwtService serviceAt(Instant instant) {
        return new JwtService(SECRET, TTL, Clock.fixed(instant, ZoneOffset.UTC));
    }

    /** A builder holding the claims of a valid token for Alice; tests override one part and sign it. */
    private static JwtBuilder validClaims() {
        return Jwts.builder()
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

    private void assertRejected(String token, Class<? extends Throwable> cause) {
        assertRejected(jwtService, token, cause);
    }

    private static void assertRejected(JwtService service, String token, Class<? extends Throwable> cause) {
        assertThatExceptionOfType(InvalidTokenException.class)
                .isThrownBy(() -> service.verifyAccessToken(token))
                .withCauseInstanceOf(cause);
    }

    private static String decode(String part) {
        return new String(Base64.getUrlDecoder().decode(part), StandardCharsets.UTF_8);
    }

    private static String encode(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }
}
