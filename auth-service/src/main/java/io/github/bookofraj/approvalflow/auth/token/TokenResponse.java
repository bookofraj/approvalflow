package io.github.bookofraj.approvalflow.auth.token;

/** @param expiresIn lifetime of the access token in seconds */
public record TokenResponse(String accessToken, String refreshToken, String tokenType, long expiresIn) {
}
