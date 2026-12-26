package io.github.bookofraj.approvalflow.security;

/** The Redis key format for revoked access tokens, shared by auth-service (writes) and the gateway (reads). */
public final class TokenBlacklist {

    private static final String KEY_PREFIX = "jwt:blacklist:";

    private TokenBlacklist() {
    }

    /** @param tokenId the token's {@code jti} claim, see {@link VerifiedToken#tokenId()} */
    public static String key(String tokenId) {
        return KEY_PREFIX + tokenId;
    }
}
