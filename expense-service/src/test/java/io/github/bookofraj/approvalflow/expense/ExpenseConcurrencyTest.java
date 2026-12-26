package io.github.bookofraj.approvalflow.expense;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.bookofraj.approvalflow.security.AuthUser;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.transaction.support.TransactionTemplate;

class ExpenseConcurrencyTest extends ExpenseApiTest {

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private TransactionTemplate transaction;

    @RepeatedTest(20)
    void onlyOneOfTwoSimultaneousApprovalsSucceeds() throws Exception {
        long id = submit(alice);

        List<Integer> statuses = runTogether(
                () -> actStatus(manager, id, "approve"), () -> actStatus(manager, id, "approve"));

        assertThat(statuses).containsExactlyInAnyOrder(200, 409);
        assertThat(historyOf(id)).containsExactly("SUBMITTED", "APPROVED");
    }

    @RepeatedTest(20)
    void onlyOneOfASimultaneousApprovalAndCancellationSucceeds() throws Exception {
        long id = submit(alice);

        List<Integer> statuses = runTogether(
                () -> actStatus(manager, id, "approve"), () -> actStatus(alice, id, "cancel"));

        assertThat(statuses).containsExactlyInAnyOrder(200, 409);
        String winner = statuses.getFirst() == 200 ? "APPROVED" : "CANCELLED";
        assertThat(currentStatus(id)).isEqualTo(winner);
        assertThat(historyOf(id)).containsExactly("SUBMITTED", winner);
    }

    /**
     * The tests above can also pass because the slower request already sees the new status. Here the
     * approval has certainly read the old version, so only the version check can stop it.
     */
    @Test
    void approvalBasedOnAStaleVersionIsAConflict() throws Exception {
        long id = submit(alice);

        try (ExecutorService executor = Executors.newSingleThreadExecutor()) {
            Future<MockHttpServletResponse> approval = transaction.execute(tx -> {
                jdbc.update("UPDATE expenses SET version = version + 1 WHERE id = ?", id);
                Future<MockHttpServletResponse> request = executor.submit(
                        () -> act(manager, id, "approve").andReturn().getResponse());
                // It reads the committed version, then waits for this transaction's lock on the row.
                waitUntilAnotherTransactionIsBlocked();
                return request;
            });

            MockHttpServletResponse response = approval.get();
            assertThat(response.getStatus()).isEqualTo(409);
            assertThat(response.getContentAsString()).contains("changed by someone else");
        }
        assertThat(currentStatus(id)).isEqualTo("SUBMITTED");
        assertThat(historyOf(id)).containsExactly("SUBMITTED");
    }

    private int actStatus(AuthUser user, long id, String action) throws Exception {
        return act(user, id, action).andReturn().getResponse().getStatus();
    }

    private String currentStatus(long id) {
        return jdbc.queryForObject("SELECT status FROM expenses WHERE id = ?", String.class, id);
    }

    private List<String> historyOf(long id) {
        return jdbc.queryForList(
                "SELECT to_status FROM expense_history WHERE expense_id = ? ORDER BY id", String.class, id);
    }

    private void waitUntilAnotherTransactionIsBlocked() {
        Instant deadline = Instant.now().plus(Duration.ofSeconds(10));
        while (jdbc.queryForObject("SELECT count(*) FROM pg_locks WHERE NOT granted", Integer.class) == 0) {
            assertThat(Instant.now()).as("the approval should wait for the row lock").isBefore(deadline);
            Thread.onSpinWait();
        }
    }

    /** Starts both actions at the same moment and returns their results in order. */
    private static <T> List<T> runTogether(Callable<? extends T> first, Callable<? extends T> second) throws Exception {
        CyclicBarrier start = new CyclicBarrier(2);
        try (ExecutorService executor = Executors.newFixedThreadPool(2)) {
            Future<T> one = executor.submit(() -> {
                start.await();
                return first.call();
            });
            Future<T> two = executor.submit(() -> {
                start.await();
                return second.call();
            });
            return List.of(one.get(), two.get());
        }
    }
}
