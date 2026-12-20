package io.github.bookofraj.approvalflow.security;

import java.time.Instant;

/**
 * The contents of an access token that passed verification.
 *
 * @param tokenId the {@code jti} claim, which identifies this token when it is revoked
 */
public record VerifiedToken(AuthUser user, String tokenId, Instant expiresAt) {
}
