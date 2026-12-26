package io.github.bookofraj.approvalflow.expense;

/** The approval workflow: which status an expense can move to next. */
public enum ExpenseStatus {

    SUBMITTED,
    APPROVED,
    REJECTED,
    CANCELLED,
    PAID;

    public boolean canBecome(ExpenseStatus next) {
        return switch (this) {
            case SUBMITTED -> next == APPROVED || next == REJECTED || next == CANCELLED;
            case APPROVED -> next == PAID;
            case REJECTED, CANCELLED, PAID -> false;
        };
    }
}
