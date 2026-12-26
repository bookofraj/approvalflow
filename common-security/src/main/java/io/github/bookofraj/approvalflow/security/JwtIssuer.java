package io.github.bookofraj.approvalflow.security;

import io.jsonwebtoken.Jwts;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

/** Issues RS256-signed access tokens. Only auth-service has the private key this needs. */
public class JwtIssuer {

    private final PrivateKey privateKey;
    private final String keyId;
    private final Duration accessTokenTtl;
    private final Clock clock;

    /** @param keyPair an RSA key pair */
    public JwtIssuer(KeyPair keyPair, Duration accessTokenTtl, Clock clock) {
        this.privateKey = keyPair.getPrivate();
        this.keyId = RsaKeys.keyId((RSAPublicKey) keyPair.getPublic());
        this.accessTokenTtl = accessTokenTtl;
        this.clock = clock;
    }

    public String issueAccessToken(AuthUser user) {
        Instant now = clock.instant();
        return Jwts.builder()
                .header().keyId(keyId).and()
                .issuer(AccessTokenClaims.ISSUER)
                .subject(user.id().toString())
                .id(UUID.randomUUID().toString())
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(accessTokenTtl)))
                .claim(AccessTokenClaims.TYPE, AccessTokenClaims.ACCESS_TYPE)
                .claim(AccessTokenClaims.EMAIL, user.email())
                .claim(AccessTokenClaims.NAME, user.name())
                .claim(AccessTokenClaims.MANAGER, user.managerId())
                .claim(AccessTokenClaims.ROLES, user.roles())
                .claim(AccessTokenClaims.PERMISSIONS, user.permissions())
                // Set explicitly: by default jjwt picks the algorithm from the key length.
                .signWith(privateKey, Jwts.SIG.RS256)
                .compact();
    }
}
