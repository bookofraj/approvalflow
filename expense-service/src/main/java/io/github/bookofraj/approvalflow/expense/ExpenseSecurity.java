package io.github.bookofraj.approvalflow.expense;

import io.github.bookofraj.approvalflow.security.AuthUser;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

/**
 * Ownership checks for {@code @PreAuthorize} expressions.
 *
 * <p>They run before the service loads the expense again to change it. That is safe because an expense's
 * employee and manager never change. Every check throws {@link ExpenseNotFoundException}, and so returns
 * 404, if the expense doesn't exist.
 */
@Component("expenseSecurity")
class ExpenseSecurity {

    private final ExpenseRepository expenses;

    ExpenseSecurity(ExpenseRepository expenses) {
        this.expenses = expenses;
    }

    public boolean isOwner(Long expenseId, Authentication authentication) {
        return isOwner(getExpense(expenseId), currentUser(authentication));
    }

    public boolean isApprover(Long expenseId, Authentication authentication) {
        return isApprover(getExpense(expenseId), currentUser(authentication));
    }

    public boolean canView(Long expenseId, Authentication authentication) {
        Expense expense = getExpense(expenseId);
        AuthUser user = currentUser(authentication);
        return isOwner(expense, user)
                || isApprover(expense, user)
                || user.permissions().contains("EXPENSE_VIEW_ALL");
    }

    private Expense getExpense(Long id) {
        return expenses.findById(id).orElseThrow(() -> new ExpenseNotFoundException(id));
    }

    private static boolean isOwner(Expense expense, AuthUser user) {
        return expense.getEmployeeId().equals(user.id());
    }

    private static boolean isApprover(Expense expense, AuthUser user) {
        return expense.getManagerId().equals(user.id());
    }

    private static AuthUser currentUser(Authentication authentication) {
        return (AuthUser) authentication.getPrincipal();
    }
}
