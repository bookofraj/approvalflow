package io.github.bookofraj.approvalflow.expense;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
import java.util.Set;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class ExpenseStatusTest {

    private static final Map<ExpenseStatus, Set<ExpenseStatus>> ALLOWED = Map.of(
            ExpenseStatus.SUBMITTED, Set.of(ExpenseStatus.APPROVED, ExpenseStatus.REJECTED, ExpenseStatus.CANCELLED),
            ExpenseStatus.APPROVED, Set.of(ExpenseStatus.PAID),
            ExpenseStatus.REJECTED, Set.of(),
            ExpenseStatus.CANCELLED, Set.of(),
            ExpenseStatus.PAID, Set.of());

    @ParameterizedTest
    @EnumSource
    void allowsOnlyTheWorkflowTransitions(ExpenseStatus from) {
        for (ExpenseStatus to : ExpenseStatus.values()) {
            assertThat(from.canBecome(to)).as("%s to %s", from, to).isEqualTo(ALLOWED.get(from).contains(to));
        }
    }
}
