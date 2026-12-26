package io.github.bookofraj.approvalflow.expense;

import io.github.bookofraj.approvalflow.security.AuthUser;
import jakarta.validation.Valid;
import java.net.URI;
import java.util.List;
import org.springframework.data.web.PagedModel;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/expenses")
class ExpenseController {

    private final ExpenseService expenseService;

    ExpenseController(ExpenseService expenseService) {
        this.expenseService = expenseService;
    }

    @PostMapping
    @PreAuthorize("hasAuthority('EXPENSE_CREATE')")
    ResponseEntity<ExpenseResponse> submit(
            @Valid @RequestBody CreateExpenseRequest request, @AuthenticationPrincipal AuthUser currentUser) {
        ExpenseResponse expense = expenseService.submit(request, currentUser);
        return ResponseEntity.created(URI.create("/api/expenses/" + expense.id())).body(expense);
    }

    @GetMapping("/mine")
    @PreAuthorize("hasAuthority('EXPENSE_VIEW_OWN')")
    PagedModel<ExpenseResponse> findMine(
            @Valid PageRequestParams page, @AuthenticationPrincipal AuthUser currentUser) {
        return new PagedModel<>(expenseService.findByEmployee(currentUser.id(), page.newestFirst()));
    }

    @GetMapping("/team")
    @PreAuthorize("hasAuthority('EXPENSE_VIEW_TEAM')")
    PagedModel<ExpenseResponse> findTeam(
            @Valid PageRequestParams page, @AuthenticationPrincipal AuthUser currentUser) {
        return new PagedModel<>(expenseService.findByManager(currentUser.id(), page.newestFirst()));
    }

    @GetMapping
    @PreAuthorize("hasAuthority('EXPENSE_VIEW_ALL')")
    PagedModel<ExpenseResponse> findAll(
            @RequestParam(required = false) ExpenseStatus status, @Valid PageRequestParams page) {
        return new PagedModel<>(expenseService.findAll(status, page.newestFirst()));
    }

    @GetMapping("/{id}")
    @PreAuthorize("@expenseSecurity.canView(#id, authentication)")
    ExpenseResponse findById(@PathVariable Long id) {
        return expenseService.findById(id);
    }

    @GetMapping("/{id}/history")
    @PreAuthorize("@expenseSecurity.canView(#id, authentication)")
    List<ExpenseHistoryResponse> findHistory(@PathVariable Long id) {
        return expenseService.findHistory(id);
    }

    @PostMapping("/{id}/approve")
    @PreAuthorize("hasAuthority('EXPENSE_APPROVE') and @expenseSecurity.isApprover(#id, authentication)")
    ExpenseResponse approve(
            @PathVariable Long id,
            @Valid @RequestBody(required = false) ApproveRequest request,
            @AuthenticationPrincipal AuthUser currentUser) {
        return expenseService.approve(id, currentUser.id(), request == null ? null : request.comment());
    }

    @PostMapping("/{id}/reject")
    @PreAuthorize("hasAuthority('EXPENSE_APPROVE') and @expenseSecurity.isApprover(#id, authentication)")
    ExpenseResponse reject(
            @PathVariable Long id,
            @Valid @RequestBody RejectRequest request,
            @AuthenticationPrincipal AuthUser currentUser) {
        return expenseService.reject(id, currentUser.id(), request.comment());
    }

    /** Nobody can pay their own expense, so every payment involves a second person. */
    @PostMapping("/{id}/pay")
    @PreAuthorize("hasAuthority('EXPENSE_PAY') and !@expenseSecurity.isOwner(#id, authentication)")
    ExpenseResponse pay(@PathVariable Long id, @AuthenticationPrincipal AuthUser currentUser) {
        return expenseService.pay(id, currentUser.id());
    }

    @PostMapping("/{id}/cancel")
    @PreAuthorize("@expenseSecurity.isOwner(#id, authentication)")
    ExpenseResponse cancel(@PathVariable Long id, @AuthenticationPrincipal AuthUser currentUser) {
        return expenseService.cancel(id, currentUser.id());
    }
}
