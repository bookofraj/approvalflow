package io.github.bookofraj.approvalflow.auth.login;

/** @param expiresIn lifetime of the access token in seconds */
public record LoginResponse(String accessToken, String tokenType, long expiresIn) {
}
