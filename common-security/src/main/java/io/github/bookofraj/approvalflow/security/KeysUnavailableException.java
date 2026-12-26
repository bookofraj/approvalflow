package io.github.bookofraj.approvalflow.security;

/** Thrown when a token can't be checked because the public keys couldn't be fetched. The token may be valid. */
public class KeysUnavailableException extends RuntimeException {

    public KeysUnavailableException(String message) {
        super(message);
    }
}
