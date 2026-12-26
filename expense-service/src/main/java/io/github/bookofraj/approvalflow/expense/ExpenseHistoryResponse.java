package io.github.bookofraj.approvalflow.expense;

import java.time.Instant;

/** @param from {@code null} for the submission */
public record ExpenseHistoryResponse(
        ExpenseStatus from, ExpenseStatus to, Long actorId, String comment, Instant timestamp) {

    static ExpenseHistoryResponse from(ExpenseHistory entry) {
        return new ExpenseHistoryResponse(
                entry.getFromStatus(),
                entry.getToStatus(),
                entry.getActorId(),
                entry.getComment(),
                entry.getCreatedAt());
    }
}
