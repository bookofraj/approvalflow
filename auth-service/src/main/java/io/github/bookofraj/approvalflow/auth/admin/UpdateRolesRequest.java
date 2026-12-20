package io.github.bookofraj.approvalflow.auth.admin;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import java.util.Set;

/** @param roles the complete new set of roles */
public record UpdateRolesRequest(@NotEmpty Set<@NotBlank String> roles) {
}
