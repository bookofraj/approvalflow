package io.github.bookofraj.approvalflow.expense;

import jakarta.validation.constraints.Digits;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import java.math.BigDecimal;

/** @param description optional */
public record CreateExpenseRequest(
        @NotBlank @Size(max = 100) String title,
        @Size(max = 1000) String description,
        @NotNull @Positive @Digits(integer = 10, fraction = 2) BigDecimal amount) {
}
