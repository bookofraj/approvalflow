package io.github.bookofraj.approvalflow.expense;

import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

interface ExpenseHistoryRepository extends JpaRepository<ExpenseHistory, Long> {

    List<ExpenseHistory> findByExpenseIdOrderById(Long expenseId);
}
