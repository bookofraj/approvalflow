package io.github.bookofraj.approvalflow.auth.login;

import io.github.bookofraj.approvalflow.auth.token.AccessTokenBlacklist;
import io.github.bookofraj.approvalflow.auth.token.TokenService;
import io.github.bookofraj.approvalflow.security.VerifiedToken;
import org.springframework.stereotype.Service;

/**
 * Ends sessions by revoking refresh tokens in Postgres and the current access token in Redis.
 *
 * <p>Not transactional on purpose: the Postgres change is committed before Redis is called. If Redis is
 * down the request fails, but the session can no longer be refreshed and the client can safely retry.
 */
@Service
class LogoutService {

    private final TokenService tokenService;
    private final AccessTokenBlacklist accessTokenBlacklist;

    LogoutService(TokenService tokenService, AccessTokenBlacklist accessTokenBlacklist) {
        this.tokenService = tokenService;
        this.accessTokenBlacklist = accessTokenBlacklist;
    }

    /** @param refreshToken the session's refresh token, or {@code null} if the client didn't send one */
    void logout(VerifiedToken accessToken, String refreshToken) {
        if (refreshToken != null) {
            tokenService.revokeFamily(accessToken.user().id(), refreshToken);
        }
        accessTokenBlacklist.add(accessToken);
    }

    /** Access tokens held by the user's other devices aren't tracked, so those work until they expire. */
    void logoutAll(VerifiedToken accessToken) {
        tokenService.revokeAll(accessToken.user().id());
        accessTokenBlacklist.add(accessToken);
    }
}
