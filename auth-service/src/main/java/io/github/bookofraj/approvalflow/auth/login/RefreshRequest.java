package io.github.bookofraj.approvalflow.auth.login;

import jakarta.validation.constraints.NotBlank;

public record RefreshRequest(@NotBlank String refreshToken) {
}
