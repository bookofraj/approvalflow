package io.github.bookofraj.approvalflow.auth.admin;

/** @param managerId the new manager, or {@code null} to remove the current one */
public record UpdateManagerRequest(Long managerId) {
}
