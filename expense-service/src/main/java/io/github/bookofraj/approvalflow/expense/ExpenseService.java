package io.github.bookofraj.approvalflow.expense;

import io.github.bookofraj.approvalflow.security.AuthUser;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Submits expenses and moves them through the workflow. The controller checks who may do what. */
@Service
@Transactional
class ExpenseService {

    private final ExpenseRepository expenses;
    private final ExpenseHistoryRepository history;
    private final Clock clock;

    ExpenseService(ExpenseRepository expenses, ExpenseHistoryRepository history, Clock clock) {
        this.expenses = expenses;
        this.history = history;
        this.clock = clock;
    }

    /** @throws NoManagerException if the employee has no manager */
    public ExpenseResponse submit(CreateExpenseRequest request, AuthUser employee) {
        if (employee.managerId() == null) {
            throw new NoManagerException();
        }
        Instant now = clock.instant();
        Expense expense = expenses.save(new Expense(
                employee.id(), employee.managerId(), request.title(), request.description(), request.amount(), now));
        history.save(new ExpenseHistory(expense.getId(), null, expense.getStatus(), employee.id(), null, now));
        return ExpenseResponse.from(expense);
    }

    public ExpenseResponse approve(Long id, Long actorId, String comment) {
        return transition(id, ExpenseStatus.APPROVED, actorId, comment);
    }

    public ExpenseResponse reject(Long id, Long actorId, String comment) {
        return transition(id, ExpenseStatus.REJECTED, actorId, comment);
    }

    public ExpenseResponse cancel(Long id, Long actorId) {
        return transition(id, ExpenseStatus.CANCELLED, actorId, null);
    }

    public ExpenseResponse pay(Long id, Long actorId) {
        return transition(id, ExpenseStatus.PAID, actorId, null);
    }

    @Transactional(readOnly = true)
    public ExpenseResponse findById(Long id) {
        return ExpenseResponse.from(getExpense(id));
    }

    @Transactional(readOnly = true)
    public List<ExpenseHistoryResponse> findHistory(Long id) {
        return history.findByExpenseIdOrderById(id).stream().map(ExpenseHistoryResponse::from).toList();
    }

    @Transactional(readOnly = true)
    public Page<ExpenseResponse> findByEmployee(Long employeeId, Pageable pageable) {
        return expenses.findByEmployeeId(employeeId, pageable).map(ExpenseResponse::from);
    }

    @Transactional(readOnly = true)
    public Page<ExpenseResponse> findByManager(Long managerId, Pageable pageable) {
        return expenses.findByManagerId(managerId, pageable).map(ExpenseResponse::from);
    }

    /** @param status {@code null} for every status */
    @Transactional(readOnly = true)
    public Page<ExpenseResponse> findAll(ExpenseStatus status, Pageable pageable) {
        Page<Expense> page = status == null ? expenses.findAll(pageable) : expenses.findByStatus(status, pageable);
        return page.map(ExpenseResponse::from);
    }

    /**
     * Changes the status and records it in the history, in one transaction.
     *
     * <p>Two simultaneous changes can both pass the workflow check. The version check then fails the one
     * that commits last, which also rolls back its history row.
     */
    private ExpenseResponse transition(Long id, ExpenseStatus next, Long actorId, String comment) {
        Expense expense = getExpense(id);
        ExpenseStatus previous = expense.getStatus();
        Instant now = clock.instant();
        expense.transitionTo(next, now);
        history.save(new ExpenseHistory(id, previous, next, actorId, comment, now));
        return ExpenseResponse.from(expense);
    }

    private Expense getExpense(Long id) {
        return expenses.findById(id).orElseThrow(() -> new ExpenseNotFoundException(id));
    }
}
