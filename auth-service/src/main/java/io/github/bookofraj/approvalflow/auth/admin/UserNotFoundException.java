package io.github.bookofraj.approvalflow.auth.admin;

public class UserNotFoundException extends RuntimeException {

    public UserNotFoundException(Long id) {
        super("User " + id + " does not exist");
    }
}
