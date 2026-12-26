package io.github.bookofraj.approvalflow.expense;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

interface ExpenseRepository extends JpaRepository<Expense, Long> {

    Page<Expense> findByEmployeeId(Long employeeId, Pageable pageable);

    Page<Expense> findByManagerId(Long managerId, Pageable pageable);

    Page<Expense> findByStatus(ExpenseStatus status, Pageable pageable);
}
