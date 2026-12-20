package io.github.bookofraj.approvalflow.auth.login;

import io.github.bookofraj.approvalflow.auth.config.JwtProperties;
import io.github.bookofraj.approvalflow.auth.user.Permission;
import io.github.bookofraj.approvalflow.auth.user.Role;
import io.github.bookofraj.approvalflow.auth.user.User;
import io.github.bookofraj.approvalflow.auth.user.UserRepository;
import io.github.bookofraj.approvalflow.security.AuthUser;
import io.github.bookofraj.approvalflow.security.JwtService;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class LoginService {

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final JwtProperties jwtProperties;
    private final String dummyHash;

    LoginService(
            UserRepository users,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            JwtProperties jwtProperties) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.jwtProperties = jwtProperties;
        this.dummyHash = passwordEncoder.encode(UUID.randomUUID().toString());
    }

    /**
     * Checks the credentials and issues an access token.
     *
     * <p>Every attempt runs exactly one BCrypt comparison, even for an unknown email. Otherwise unknown
     * emails would be rejected noticeably faster, which would reveal who has an account.
     */
    public LoginResponse login(LoginRequest request) {
        Optional<User> found = users.findWithRolesByEmail(User.normalizeEmail(request.email()));
        String hash = found.map(User::getPasswordHash).orElse(dummyHash);
        boolean passwordMatches = passwordEncoder.matches(request.password(), hash);

        User user = found
                .filter(candidate -> passwordMatches && candidate.isEnabled())
                .orElseThrow(InvalidCredentialsException::new);

        String accessToken = jwtService.issueAccessToken(toAuthUser(user));
        return new LoginResponse(accessToken, "Bearer", jwtProperties.accessTokenTtl().toSeconds());
    }

    private static AuthUser toAuthUser(User user) {
        Set<String> roles = user.getRoles().stream().map(Role::getName).collect(Collectors.toSet());
        Set<String> permissions = user.getRoles().stream()
                .flatMap(role -> role.getPermissions().stream())
                .map(Permission::getName)
                .collect(Collectors.toSet());
        Long managerId = user.getManager() == null ? null : user.getManager().getId();
        return new AuthUser(user.getId(), user.getEmail(), user.getName(), managerId, roles, permissions);
    }
}
