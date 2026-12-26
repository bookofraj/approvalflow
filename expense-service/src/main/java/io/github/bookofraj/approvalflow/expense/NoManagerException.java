package io.github.bookofraj.approvalflow.expense;

/** Thrown when a user without a manager submits an expense, since nobody could ever approve it. */
public class NoManagerException extends RuntimeException {

    public NoManagerException() {
        super("You need a manager to approve your expenses, and none is assigned to you");
    }
}
