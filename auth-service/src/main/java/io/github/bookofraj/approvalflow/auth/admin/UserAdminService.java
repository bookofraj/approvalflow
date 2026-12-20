package io.github.bookofraj.approvalflow.auth.admin;

import io.github.bookofraj.approvalflow.auth.token.TokenService;
import io.github.bookofraj.approvalflow.auth.user.Role;
import io.github.bookofraj.approvalflow.auth.user.RoleRepository;
import io.github.bookofraj.approvalflow.auth.user.User;
import io.github.bookofraj.approvalflow.auth.user.UserRepository;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional
public class UserAdminService {

    private static final String ADMIN_ROLE = "ADMIN";
    private static final int BCRYPT_MAX_BYTES = 72;

    private final UserRepository users;
    private final RoleRepository roles;
    private final PasswordEncoder passwordEncoder;
    private final TokenService tokenService;

    UserAdminService(
            UserRepository users, RoleRepository roles, PasswordEncoder passwordEncoder, TokenService tokenService) {
        this.users = users;
        this.roles = roles;
        this.passwordEncoder = passwordEncoder;
        this.tokenService = tokenService;
    }

    @Transactional(readOnly = true)
    public List<UserResponse> findAll() {
        return users.findAllByOrderById().stream().map(UserResponse::from).toList();
    }

    @Transactional(readOnly = true)
    public UserResponse findById(Long id) {
        return UserResponse.from(getUser(id));
    }

    public UserResponse create(CreateUserRequest request) {
        // @Size counts characters, but BCrypt's limit is in bytes.
        if (request.password().getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES) {
            throw new InvalidUserRequestException("Password must be at most " + BCRYPT_MAX_BYTES + " bytes long");
        }
        User user = new User(
                request.email(),
                request.name(),
                passwordEncoder.encode(request.password()),
                findManager(request.managerId()),
                findRoles(request.roles()));
        try {
            return UserResponse.from(users.saveAndFlush(user));
        } catch (DataIntegrityViolationException e) {
            // Relying on the constraint, not a prior lookup, also covers two simultaneous requests.
            if (violates(e, "uq_users_email")) {
                throw new UserConflictException("A user with email " + user.getEmail() + " already exists");
            }
            throw e;
        }
    }

    public UserResponse updateRoles(Long id, Set<String> roleNames, Long currentUserId) {
        User user = getUser(id);
        if (id.equals(currentUserId) && !roleNames.contains(ADMIN_ROLE)) {
            throw new UserConflictException("You cannot remove your own ADMIN role");
        }
        user.setRoles(findRoles(roleNames));
        return UserResponse.from(user);
    }

    /** Enables or disables a user. Disabling also revokes their refresh tokens. */
    public UserResponse updateEnabled(Long id, boolean enabled, Long currentUserId) {
        // Locked, so a login or refresh running right now can't add a token after the others are revoked.
        User user = users.lockById(id).orElseThrow(() -> new UserNotFoundException(id));
        if (id.equals(currentUserId) && !enabled) {
            throw new UserConflictException("You cannot disable your own account");
        }
        user.setEnabled(enabled);
        if (!enabled) {
            tokenService.revokeAll(id);
        }
        return UserResponse.from(user);
    }

    /**
     * Changes a user's manager, unless that would create a reporting cycle.
     *
     * <p>Changes run one at a time. Otherwise "A reports to B" and "B reports to A" could both pass the
     * check at the same moment and create a cycle together.
     */
    public UserResponse updateManager(Long id, Long managerId) {
        users.lockReportingLines();
        User user = getUser(id);
        User newManager = findManager(managerId);
        for (User manager = newManager; manager != null; manager = manager.getManager()) {
            if (manager.getId().equals(id)) {
                throw new UserConflictException("This manager already reports to the user, directly or indirectly");
            }
        }
        user.setManager(newManager);
        return UserResponse.from(user);
    }

    private static boolean violates(DataIntegrityViolationException e, String constraintName) {
        return e.getCause() instanceof ConstraintViolationException violation
                && constraintName.equals(violation.getConstraintName());
    }

    private User getUser(Long id) {
        return users.findById(id).orElseThrow(() -> new UserNotFoundException(id));
    }

    private User findManager(Long managerId) {
        if (managerId == null) {
            return null;
        }
        return users.findById(managerId)
                .orElseThrow(() -> new InvalidUserRequestException("Manager " + managerId + " does not exist"));
    }

    private Set<Role> findRoles(Set<String> names) {
        Set<Role> found = roles.findByNameIn(names);
        if (found.size() < names.size()) {
            Set<String> unknown = new TreeSet<>(names);
            found.forEach(role -> unknown.remove(role.getName()));
            throw new InvalidUserRequestException("Unknown roles: " + String.join(", ", unknown));
        }
        return found;
    }
}
