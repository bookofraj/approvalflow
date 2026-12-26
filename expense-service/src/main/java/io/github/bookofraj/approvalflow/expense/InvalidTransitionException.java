package io.github.bookofraj.approvalflow.expense;

/** Thrown when the workflow doesn't allow a status change. */
public class InvalidTransitionException extends RuntimeException {

    public InvalidTransitionException(ExpenseStatus from, ExpenseStatus to) {
        super("An expense that is " + from + " cannot become " + to);
    }
}
