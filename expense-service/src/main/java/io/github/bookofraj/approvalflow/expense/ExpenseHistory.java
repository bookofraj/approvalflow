package io.github.bookofraj.approvalflow.expense;

import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/** One status change of an expense. Rows are only ever added. */
@Entity
@Table(name = "expense_history")
public class ExpenseHistory {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private Long expenseId;

    @Enumerated(EnumType.STRING)
    private ExpenseStatus fromStatus;

    @Enumerated(EnumType.STRING)
    private ExpenseStatus toStatus;

    private Long actorId;

    private String comment;

    private Instant createdAt;

    protected ExpenseHistory() {
        // for JPA
    }

    /** @param fromStatus {@code null} for the submission */
    ExpenseHistory(
            Long expenseId,
            ExpenseStatus fromStatus,
            ExpenseStatus toStatus,
            Long actorId,
            String comment,
            Instant createdAt) {
        this.expenseId = expenseId;
        this.fromStatus = fromStatus;
        this.toStatus = toStatus;
        this.actorId = actorId;
        this.comment = comment;
        this.createdAt = createdAt;
    }

    public ExpenseStatus getFromStatus() {
        return fromStatus;
    }

    public ExpenseStatus getToStatus() {
        return toStatus;
    }

    public Long getActorId() {
        return actorId;
    }

    public String getComment() {
        return comment;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
