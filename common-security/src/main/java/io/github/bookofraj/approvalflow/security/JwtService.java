package io.github.bookofraj.approvalflow.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Date;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import javax.crypto.SecretKey;

/** Issues and verifies HS256-signed access tokens. */
public class JwtService {

    static final String ISSUER = "approvalflow-auth";
    static final String ACCESS_TYPE = "access";

    static final String CLAIM_TYPE = "typ";
    static final String CLAIM_EMAIL = "email";
    static final String CLAIM_NAME = "name";
    static final String CLAIM_MANAGER = "mgr";
    static final String CLAIM_ROLES = "roles";
    static final String CLAIM_PERMISSIONS = "perms";

    private static final int MIN_SECRET_BYTES = 32;

    private final SecretKey key;
    private final Duration accessTokenTtl;
    private final Clock clock;
    private final JwtParser parser;

    public JwtService(String secret, Duration accessTokenTtl, Clock clock) {
        byte[] secretBytes = secret.getBytes(StandardCharsets.UTF_8);
        if (secretBytes.length < MIN_SECRET_BYTES) {
            throw new IllegalArgumentException(
                    "JWT secret must be at least " + MIN_SECRET_BYTES + " bytes long");
        }
        this.key = Keys.hmacShaKeyFor(secretBytes);
        this.accessTokenTtl = accessTokenTtl;
        this.clock = clock;
        this.parser = Jwts.parser()
                .verifyWith(key)
                // Accept HS256 only, instead of every algorithm jjwt supports.
                .sig().clear().add(Jwts.SIG.HS256).and()
                .requireIssuer(ISSUER)
                .require(CLAIM_TYPE, ACCESS_TYPE)
                .clock(() -> Date.from(clock.instant()))
                .build();
    }

    public String issueAccessToken(AuthUser user) {
        Instant now = clock.instant();
        return Jwts.builder()
                .issuer(ISSUER)
                .subject(user.id().toString())
                .id(UUID.randomUUID().toString())
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(accessTokenTtl)))
                .claim(CLAIM_TYPE, ACCESS_TYPE)
                .claim(CLAIM_EMAIL, user.email())
                .claim(CLAIM_NAME, user.name())
                .claim(CLAIM_MANAGER, user.managerId())
                .claim(CLAIM_ROLES, user.roles())
                .claim(CLAIM_PERMISSIONS, user.permissions())
                // Set explicitly: by default jjwt picks the algorithm from the key length.
                .signWith(key, Jwts.SIG.HS256)
                .compact();
    }

    /**
     * Checks the signature, expiry, issuer and type of an access token.
     *
     * @throws InvalidTokenException if any check fails
     */
    public VerifiedToken verifyAccessToken(String token) {
        try {
            Claims claims = parser.parseSignedClaims(token).getPayload();
            return new VerifiedToken(toAuthUser(claims), claims.getId(), claims.getExpiration().toInstant());
        } catch (JwtException | IllegalArgumentException e) {
            throw new InvalidTokenException("Invalid or expired access token", e);
        }
    }

    private static AuthUser toAuthUser(Claims claims) {
        return new AuthUser(
                Long.valueOf(claims.getSubject()),
                claims.get(CLAIM_EMAIL, String.class),
                claims.get(CLAIM_NAME, String.class),
                claims.get(CLAIM_MANAGER, Long.class),
                stringSet(claims, CLAIM_ROLES),
                stringSet(claims, CLAIM_PERMISSIONS));
    }

    private static Set<String> stringSet(Claims claims, String name) {
        if (claims.get(name) instanceof Collection<?> values) {
            return values.stream().map(String::valueOf).collect(Collectors.toSet());
        }
        throw new MalformedJwtException("Claim '" + name + "' must be a list");
    }
}
