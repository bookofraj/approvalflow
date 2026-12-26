package io.github.bookofraj.approvalflow.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Header;
import io.jsonwebtoken.JwsHeader;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import java.security.PublicKey;
import java.time.Clock;
import java.util.Collection;
import java.util.Date;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.function.Function;
import java.util.stream.Collectors;

/** Verifies access tokens with public keys, so it can't be used to issue any. */
public class JwtVerifier {

    private final PublicKeySource keys;
    private final Clock clock;

    public JwtVerifier(PublicKeySource keys, Clock clock) {
        this.keys = keys;
        this.clock = clock;
    }

    /**
     * Checks the signature, expiry, issuer and type of an access token. May block while keys are fetched.
     *
     * @throws InvalidTokenException if any check fails
     * @throws KeysUnavailableException if the token can't be checked right now
     */
    public VerifiedToken verifyAccessToken(String token) {
        try {
            return verifyAccessTokenAsync(token).join();
        } catch (CompletionException e) {
            throw e.getCause() instanceof RuntimeException cause ? cause : e;
        }
    }

    /** Like {@link #verifyAccessToken}, but never blocks: the future completes with the exception instead. */
    public CompletableFuture<VerifiedToken> verifyAccessTokenAsync(String token) {
        try {
            return CompletableFuture.completedFuture(verify(token, keyId ->
                    keys.findCached(keyId).orElseThrow(() -> new KeyNotCachedException(keyId))));
        } catch (KeyNotCachedException e) {
            return keys.find(e.keyId).thenApply(key -> verify(token, keyId -> requireKey(key)));
        } catch (InvalidTokenException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    private VerifiedToken verify(String token, Function<String, PublicKey> keyById) {
        try {
            Claims claims = Jwts.parser()
                    .keyLocator(header -> keyById.apply(keyId(header)))
                    // Accept RS256 only, instead of every algorithm jjwt supports. This is checked before
                    // the key is looked up, so other tokens never cause keys to be fetched.
                    .sig().clear().add(Jwts.SIG.RS256).and()
                    .requireIssuer(AccessTokenClaims.ISSUER)
                    .require(AccessTokenClaims.TYPE, AccessTokenClaims.ACCESS_TYPE)
                    .clock(() -> Date.from(clock.instant()))
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();
            return new VerifiedToken(toAuthUser(claims), claims.getId(), claims.getExpiration().toInstant());
        } catch (JwtException | IllegalArgumentException e) {
            throw new InvalidTokenException("Invalid or expired access token", e);
        }
    }

    private static String keyId(Header header) {
        if (header instanceof JwsHeader jwsHeader && jwsHeader.getKeyId() != null) {
            return jwsHeader.getKeyId();
        }
        throw new UnsupportedJwtException("Access tokens must name their key");
    }

    private static PublicKey requireKey(Optional<PublicKey> key) {
        return key.orElseThrow(() -> new UnsupportedJwtException("Access token is signed with an unknown key"));
    }

    private static AuthUser toAuthUser(Claims claims) {
        return new AuthUser(
                Long.valueOf(claims.getSubject()),
                claims.get(AccessTokenClaims.EMAIL, String.class),
                claims.get(AccessTokenClaims.NAME, String.class),
                claims.get(AccessTokenClaims.MANAGER, Long.class),
                stringSet(claims, AccessTokenClaims.ROLES),
                stringSet(claims, AccessTokenClaims.PERMISSIONS));
    }

    private static Set<String> stringSet(Claims claims, String name) {
        if (claims.get(name) instanceof Collection<?> values) {
            return values.stream().map(String::valueOf).collect(Collectors.toSet());
        }
        throw new MalformedJwtException("Claim '" + name + "' must be a list");
    }

    /** Leaves the parser, so the key can be looked up without blocking inside it. */
    private static final class KeyNotCachedException extends RuntimeException {

        private final String keyId;

        private KeyNotCachedException(String keyId) {
            this.keyId = keyId;
        }
    }
}
