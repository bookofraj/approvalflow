package io.github.bookofraj.approvalflow.expense;

import java.math.BigDecimal;
import java.time.Instant;

public record ExpenseResponse(
        Long id,
        Long employeeId,
        Long managerId,
        String title,
        String description,
        BigDecimal amount,
        ExpenseStatus status,
        Instant createdAt,
        Instant updatedAt) {

    static ExpenseResponse from(Expense expense) {
        return new ExpenseResponse(
                expense.getId(),
                expense.getEmployeeId(),
                expense.getManagerId(),
                expense.getTitle(),
                expense.getDescription(),
                expense.getAmount(),
                expense.getStatus(),
                expense.getCreatedAt(),
                expense.getUpdatedAt());
    }
}
