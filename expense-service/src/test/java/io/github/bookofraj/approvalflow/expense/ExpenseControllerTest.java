package io.github.bookofraj.approvalflow.expense;

import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import io.github.bookofraj.approvalflow.security.AuthUser;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.MediaType;

class ExpenseControllerTest extends ExpenseApiTest {

    private static final long UNKNOWN_ID = 999_999_999;

    // Submitting

    @Test
    void submitTakesEmployeeAndManagerFromTheToken() throws Exception {
        postAs(alice, "/api/expenses", """
                {"title": "Hotel", "description": "Two nights", "amount": 99.5, "employeeId": 777, "managerId": 888}""")
                .andExpect(status().isCreated())
                .andExpect(header().exists("Location"))
                .andExpect(jsonPath("$.employeeId").value(alice.id()))
                .andExpect(jsonPath("$.managerId").value(manager.id()))
                .andExpect(jsonPath("$.amount").value(99.50))
                .andExpect(jsonPath("$.status").value("SUBMITTED"));
    }

    @Test
    void submitWithoutAManagerIsAConflict() throws Exception {
        AuthUser nobodysReport = user(null, Set.of("EXPENSE_CREATE"));

        postAs(nobodysReport, "/api/expenses", """
                {"title": "Hotel", "amount": 10}""")
                .andExpect(status().isConflict())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON));
    }

    @Test
    void submitNeedsPermission() throws Exception {
        postAs(admin, "/api/expenses", """
                {"title": "Hotel", "amount": 10}""").andExpect(status().isForbidden());
    }

    @ParameterizedTest
    @ValueSource(strings = {"0", "-5", "1.234", "10000000000", "null"})
    void submitRejectsInvalidAmounts(String amount) throws Exception {
        postAs(alice, "/api/expenses", "{\"title\": \"Hotel\", \"amount\": " + amount + "}")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.amount").exists());
    }

    @Test
    void submitRejectsABlankTitle() throws Exception {
        postAs(alice, "/api/expenses", """
                {"title": " ", "amount": 10}""")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.title").exists());
    }

    // Viewing

    @Test
    void ownerManagerAndViewAllHoldersCanViewAnExpenseAndItsHistory() throws Exception {
        long id = submit(alice);

        for (String path : new String[] {"/api/expenses/" + id, "/api/expenses/" + id + "/history"}) {
            for (AuthUser user : new AuthUser[] {alice, manager, finance, admin}) {
                getAs(user, path).andExpect(status().isOk());
            }
            for (AuthUser user : new AuthUser[] {bob, otherManager}) {
                getAs(user, path).andExpect(status().isForbidden());
            }
        }
    }

    @Test
    void mineListsOnlyTheCallersExpensesNewestFirst() throws Exception {
        long first = submit(alice);
        long second = submit(alice);
        submit(bob);

        getAs(alice, "/api/expenses/mine")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].id", contains((int) second, (int) first)));
    }

    @Test
    void teamListsOnlyExpensesTheCallerDecides() throws Exception {
        long first = submit(alice);
        long second = submit(bob);

        getAs(manager, "/api/expenses/team")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].id", contains((int) second, (int) first)));
        getAs(otherManager, "/api/expenses/team").andExpect(jsonPath("$.content", hasSize(0)));
    }

    @Test
    void allCanBeFilteredByStatus() throws Exception {
        long approved = submit(alice);
        act(manager, approved, "approve");
        long submitted = submit(alice);

        getAs(finance, "/api/expenses?status=APPROVED")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].id").value(approved))
                .andExpect(jsonPath("$.content[*].status", everyItem(is("APPROVED"))));
        getAs(admin, "/api/expenses").andExpect(jsonPath("$.content[0].id").value(submitted));
        getAs(finance, "/api/expenses?status=LOST").andExpect(status().isBadRequest());
    }

    @Test
    void listsNeedTheirPermission() throws Exception {
        getAs(admin, "/api/expenses/mine").andExpect(status().isForbidden());
        getAs(alice, "/api/expenses/team").andExpect(status().isForbidden());
        getAs(alice, "/api/expenses").andExpect(status().isForbidden());
        getAs(manager, "/api/expenses").andExpect(status().isForbidden());
    }

    @Test
    void listsArePaginated() throws Exception {
        long first = submit(alice);
        submit(alice);
        submit(alice);

        getAs(alice, "/api/expenses/mine?page=1&size=2")
                .andExpect(jsonPath("$.content[*].id", contains((int) first)))
                .andExpect(jsonPath("$.page.totalElements").value(3))
                .andExpect(jsonPath("$.page.totalPages").value(2));
    }

    @ParameterizedTest
    @CsvSource({"page=-1, page", "size=0, size", "size=101, size", "size=abc, size"})
    void invalidPageParametersAreABadRequest(String query, String field) throws Exception {
        getAs(alice, "/api/expenses/mine?" + query)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors." + field).exists());
    }

    // Workflow

    @Test
    void approvedAndPaidExpenseHasAFullHistory() throws Exception {
        long id = submit(alice);
        postAs(manager, "/api/expenses/" + id + "/approve", """
                {"comment": "Looks fine"}""")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("APPROVED"));
        act(finance, id, "pay").andExpect(status().isOk()).andExpect(jsonPath("$.status").value("PAID"));

        getAs(alice, "/api/expenses/" + id + "/history")
                .andExpect(jsonPath("$", hasSize(3)))
                .andExpect(jsonPath("$[0].from").value(nullValue()))
                .andExpect(jsonPath("$[*].to", contains("SUBMITTED", "APPROVED", "PAID")))
                .andExpect(jsonPath("$[*].actorId", contains(
                        alice.id().intValue(), manager.id().intValue(), finance.id().intValue())))
                .andExpect(jsonPath("$[1].from").value("SUBMITTED"))
                .andExpect(jsonPath("$[1].comment").value("Looks fine"))
                .andExpect(jsonPath("$[2].timestamp").exists());
    }

    @Test
    void rejectNeedsAComment() throws Exception {
        long id = submit(alice);

        postAs(manager, "/api/expenses/" + id + "/reject", """
                {"comment": " "}""")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.comment").exists());
        postAs(manager, "/api/expenses/" + id + "/reject", null).andExpect(status().isBadRequest());

        act(manager, id, "reject").andExpect(status().isOk()).andExpect(jsonPath("$.status").value("REJECTED"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"approve", "reject"})
    void onlyTheExpensesManagerCanDecide(String action) throws Exception {
        long id = submit(alice);

        for (AuthUser user : new AuthUser[] {alice, otherManager, finance, admin}) {
            act(user, id, action).andExpect(status().isForbidden());
        }
        // Being the manager isn't enough without the permission, for example after losing the role.
        AuthUser formerManager = new AuthUser(
                manager.id(), manager.email(), manager.name(), null, Set.of(), Set.of("EXPENSE_VIEW_OWN"));
        act(formerManager, id, action).andExpect(status().isForbidden());

        act(manager, id, action).andExpect(status().isOk());
    }

    @Test
    void onlyFinanceCanPay() throws Exception {
        long id = submit(alice);
        act(manager, id, "approve");

        for (AuthUser user : new AuthUser[] {alice, manager, admin}) {
            act(user, id, "pay").andExpect(status().isForbidden());
        }
    }

    @Test
    void financeCannotPayTheirOwnExpense() throws Exception {
        AuthUser financeEmployee = user(manager.id(), Set.of("EXPENSE_CREATE", "EXPENSE_VIEW_ALL", "EXPENSE_PAY"));
        long id = submit(financeEmployee);
        act(manager, id, "approve");

        act(financeEmployee, id, "pay").andExpect(status().isForbidden());

        act(finance, id, "pay").andExpect(status().isOk());
    }

    @Test
    void onlyTheOwnerCanCancel() throws Exception {
        long id = submit(alice);

        for (AuthUser user : new AuthUser[] {bob, manager, finance, admin}) {
            act(user, id, "cancel").andExpect(status().isForbidden());
        }

        act(alice, id, "cancel").andExpect(status().isOk()).andExpect(jsonPath("$.status").value("CANCELLED"));
    }

    @Test
    void invalidTransitionsAreAConflict() throws Exception {
        long submitted = submit(alice);
        act(finance, submitted, "pay")
                .andExpect(status().isConflict())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.detail").value("An expense that is SUBMITTED cannot become PAID"));

        long approved = submit(alice);
        act(manager, approved, "approve");
        act(manager, approved, "approve").andExpect(status().isConflict());
        act(manager, approved, "reject").andExpect(status().isConflict());
        act(alice, approved, "cancel").andExpect(status().isConflict());

        // Failed attempts leave no trace.
        getAs(alice, "/api/expenses/" + approved + "/history").andExpect(jsonPath("$", hasSize(2)));
    }

    // Everything

    @Test
    void unknownExpenseIsNotFound() throws Exception {
        for (AuthUser user : new AuthUser[] {alice, admin}) {
            getAs(user, "/api/expenses/" + UNKNOWN_ID)
                    .andExpect(status().isNotFound())
                    .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON));
            getAs(user, "/api/expenses/" + UNKNOWN_ID + "/history").andExpect(status().isNotFound());
        }
        act(manager, UNKNOWN_ID, "approve").andExpect(status().isNotFound());
        act(manager, UNKNOWN_ID, "reject").andExpect(status().isNotFound());
        act(finance, UNKNOWN_ID, "pay").andExpect(status().isNotFound());
        act(alice, UNKNOWN_ID, "cancel").andExpect(status().isNotFound());
    }

    @Test
    void requestsNeedAToken() throws Exception {
        mockMvc.perform(get("/api/expenses/mine")).andExpect(status().isUnauthorized());
    }

    @Test
    void healthIsPublic() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }
}
