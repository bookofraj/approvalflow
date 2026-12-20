package io.github.bookofraj.approvalflow.security;

/** Thrown when an access token is malformed, forged, expired or not an access token. */
public class InvalidTokenException extends RuntimeException {

    public InvalidTokenException(String message, Throwable cause) {
        super(message, cause);
    }
}
