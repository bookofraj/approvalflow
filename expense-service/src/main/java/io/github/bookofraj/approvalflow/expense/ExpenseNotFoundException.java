package io.github.bookofraj.approvalflow.expense;

public class ExpenseNotFoundException extends RuntimeException {

    public ExpenseNotFoundException(Long id) {
        super("Expense " + id + " does not exist");
    }
}
