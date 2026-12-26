package io.github.bookofraj.approvalflow.auth.login;

/** @param refreshToken the session's refresh token, or {@code null} to revoke only the access token */
public record LogoutRequest(String refreshToken) {
}
