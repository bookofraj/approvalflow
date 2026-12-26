package io.github.bookofraj.approvalflow.expense;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** @param comment required, so the employee knows why */
public record RejectRequest(@NotBlank @Size(max = 500) String comment) {
}
