package io.github.bookofraj.approvalflow.auth.token;

/** The refresh token can't be used. The message never says why. */
public class InvalidRefreshTokenException extends RuntimeException {

    public InvalidRefreshTokenException() {
        super("Invalid or expired refresh token");
    }
}
