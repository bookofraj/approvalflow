package io.github.bookofraj.approvalflow.auth.admin;

/** The change would break a rule about existing users, such as unique emails or no reporting cycles. */
public class UserConflictException extends RuntimeException {

    public UserConflictException(String message) {
        super(message);
    }
}
