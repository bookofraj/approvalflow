package io.github.bookofraj.approvalflow.security;

import java.util.Set;

/**
 * The authenticated user, as carried by an access token.
 *
 * @param managerId id of the user's manager, or {@code null} if they have none
 */
public record AuthUser(
        Long id,
        String email,
        String name,
        Long managerId,
        Set<String> roles,
        Set<String> permissions) {

    public AuthUser {
        roles = Set.copyOf(roles);
        permissions = Set.copyOf(permissions);
    }
}
