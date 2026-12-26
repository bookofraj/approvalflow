package io.github.bookofraj.approvalflow.expense;

import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;

/**
 * An expense and where it is in the approval workflow.
 *
 * <p>The manager is fixed when the expense is submitted. If the employee gets a new manager later, the
 * original one still decides.
 */
@Entity
@Table(name = "expenses")
public class Expense {

    private static final int AMOUNT_SCALE = 2;

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private Long employeeId;

    private Long managerId;

    private String title;

    private String description;

    private BigDecimal amount;

    @Enumerated(EnumType.STRING)
    private ExpenseStatus status;

    private Instant createdAt;

    private Instant updatedAt;

    /** Makes the slower of two simultaneous changes fail instead of overwriting the other. */
    @Version
    private Long version;

    protected Expense() {
        // for JPA
    }

    Expense(Long employeeId, Long managerId, String title, String description, BigDecimal amount, Instant now) {
        this.employeeId = employeeId;
        this.managerId = managerId;
        this.title = title;
        this.description = description;
        // UNNECESSARY rejects extra decimals instead of silently rounding money.
        this.amount = amount.setScale(AMOUNT_SCALE, RoundingMode.UNNECESSARY);
        this.status = ExpenseStatus.SUBMITTED;
        this.createdAt = now;
        this.updatedAt = now;
    }

    /** @throws InvalidTransitionException if the workflow doesn't allow this change */
    void transitionTo(ExpenseStatus next, Instant now) {
        if (!status.canBecome(next)) {
            throw new InvalidTransitionException(status, next);
        }
        status = next;
        updatedAt = now;
    }

    public Long getId() {
        return id;
    }

    public Long getEmployeeId() {
        return employeeId;
    }

    public Long getManagerId() {
        return managerId;
    }

    public String getTitle() {
        return title;
    }

    public String getDescription() {
        return description;
    }

    public BigDecimal getAmount() {
        return amount;
    }

    public ExpenseStatus getStatus() {
        return status;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }
}
