package io.github.bookofraj.approvalflow.auth.admin;

/** The request is well-formed but refers to something that isn't usable, such as an unknown role. */
public class InvalidUserRequestException extends RuntimeException {

    public InvalidUserRequestException(String message) {
        super(message);
    }
}
