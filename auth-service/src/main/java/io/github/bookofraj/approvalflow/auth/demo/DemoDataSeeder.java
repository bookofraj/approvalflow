package io.github.bookofraj.approvalflow.auth.demo;

import io.github.bookofraj.approvalflow.auth.user.Role;
import io.github.bookofraj.approvalflow.auth.user.RoleRepository;
import io.github.bookofraj.approvalflow.auth.user.User;
import io.github.bookofraj.approvalflow.auth.user.UserRepository;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/** Creates one user per role, plus a small team, the first time the service starts. */
@Component
@ConditionalOnBooleanProperty("demo-data.enabled")
class DemoDataSeeder implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(DemoDataSeeder.class);

    private final UserRepository users;
    private final RoleRepository roles;
    private final PasswordEncoder passwordEncoder;
    private final String password;

    DemoDataSeeder(
            UserRepository users,
            RoleRepository roles,
            PasswordEncoder passwordEncoder,
            @Value("${demo-data.password}") String password) {
        this.users = users;
        this.roles = roles;
        this.passwordEncoder = passwordEncoder;
        this.password = password;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        if (users.count() > 0) {
            return;
        }
        createUser("admin@approvalflow.dev", "Admin", null, "ADMIN");
        createUser("finance@approvalflow.dev", "Finance", null, "FINANCE", "EMPLOYEE");
        User manager = createUser("manager@approvalflow.dev", "Manager", null, "MANAGER", "EMPLOYEE");
        createUser("alice@approvalflow.dev", "Alice", manager, "EMPLOYEE");
        createUser("bob@approvalflow.dev", "Bob", manager, "EMPLOYEE");
        log.info("Created {} demo users", users.count());
    }

    private User createUser(String email, String name, User manager, String... roleNames) {
        Set<Role> userRoles = roles.findByNameIn(Set.of(roleNames));
        return users.save(new User(email, name, passwordEncoder.encode(password), manager, userRoles));
    }
}
