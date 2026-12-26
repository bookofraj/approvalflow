package io.github.bookofraj.approvalflow.expense;

import jakarta.validation.constraints.Size;

/** @param comment optional */
public record ApproveRequest(@Size(max = 500) String comment) {
}
