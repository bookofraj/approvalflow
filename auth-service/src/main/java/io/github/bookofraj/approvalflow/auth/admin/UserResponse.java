package io.github.bookofraj.approvalflow.auth.admin;

import io.github.bookofraj.approvalflow.auth.user.Role;
import io.github.bookofraj.approvalflow.auth.user.User;
import java.time.Instant;
import java.util.List;

public record UserResponse(
        Long id, String email, String name, boolean enabled, Long managerId, List<String> roles, Instant createdAt) {

    static UserResponse from(User user) {
        return new UserResponse(
                user.getId(),
                user.getEmail(),
                user.getName(),
                user.isEnabled(),
                user.getManager() == null ? null : user.getManager().getId(),
                user.getRoles().stream().map(Role::getName).sorted().toList(),
                user.getCreatedAt());
    }
}
