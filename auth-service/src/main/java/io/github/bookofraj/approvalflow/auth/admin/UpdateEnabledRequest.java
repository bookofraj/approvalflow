package io.github.bookofraj.approvalflow.auth.admin;

import jakarta.validation.constraints.NotNull;

public record UpdateEnabledRequest(@NotNull Boolean enabled) {
}
