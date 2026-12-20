package io.github.bookofraj.approvalflow.auth.login;

/** Login failed. The message never says why, so it can't reveal which emails exist. */
public class InvalidCredentialsException extends RuntimeException {

    public InvalidCredentialsException() {
        super("Invalid email or password");
    }
}
