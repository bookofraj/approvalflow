package io.github.bookofraj.approvalflow.auth.token;

import io.github.bookofraj.approvalflow.security.TokenBlacklist;
import io.github.bookofraj.approvalflow.security.VerifiedToken;
import java.time.Clock;
import java.time.Duration;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

/** Revokes access tokens before they expire. The gateway rejects the ones listed here. */
@Component
public class AccessTokenBlacklist {

    private final StringRedisTemplate redis;
    private final Clock clock;

    AccessTokenBlacklist(StringRedisTemplate redis, Clock clock) {
        this.redis = redis;
        this.clock = clock;
    }

    /** Lists the token until it expires. After that its expiry is enough to reject it, so Redis drops the key. */
    public void add(VerifiedToken token) {
        Duration remaining = Duration.between(clock.instant(), token.expiresAt());
        // Redis rejects a TTL below one millisecond, and the token may have expired during this request.
        if (remaining.toMillis() > 0) {
            redis.opsForValue().set(TokenBlacklist.key(token.tokenId()), "revoked", remaining);
        }
    }
}
