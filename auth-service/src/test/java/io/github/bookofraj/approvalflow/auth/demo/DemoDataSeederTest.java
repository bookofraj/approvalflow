package io.github.bookofraj.approvalflow.auth.demo;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.bookofraj.approvalflow.auth.PostgresTestConfiguration;
import io.github.bookofraj.approvalflow.auth.user.Role;
import io.github.bookofraj.approvalflow.auth.user.User;
import io.github.bookofraj.approvalflow.auth.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.testcontainers.junit.jupiter.Testcontainers;

@SpringBootTest(properties = "SEED_PASSWORD=Custom@456")
@Import(PostgresTestConfiguration.class)
@Testcontainers(disabledWithoutDocker = true)
@Transactional
class DemoDataSeederTest {

    private final DemoDataSeeder seeder;
    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;

    @Autowired
    DemoDataSeederTest(DemoDataSeeder seeder, UserRepository users, PasswordEncoder passwordEncoder) {
        this.seeder = seeder;
        this.users = users;
        this.passwordEncoder = passwordEncoder;
    }

    @ParameterizedTest
    @CsvSource({
        "admin@approvalflow.dev, ADMIN,",
        "finance@approvalflow.dev, FINANCE EMPLOYEE,",
        "manager@approvalflow.dev, MANAGER EMPLOYEE,",
        "alice@approvalflow.dev, EMPLOYEE, manager@approvalflow.dev",
        "bob@approvalflow.dev, EMPLOYEE, manager@approvalflow.dev"
    })
    void createsDemoUserOnStartup(String email, String expectedRoles, String expectedManager) {
        User user = users.findWithRolesByEmail(email).orElseThrow();

        assertThat(user.getRoles()).extracting(Role::getName)
                .containsExactlyInAnyOrder(expectedRoles.split(" "));
        assertThat(user.getManager() == null ? null : user.getManager().getEmail()).isEqualTo(expectedManager);
        assertThat(passwordEncoder.matches("Custom@456", user.getPasswordHash())).isTrue();
    }

    @Test
    void doesNothingWhenUsersAlreadyExist() {
        seeder.run(new DefaultApplicationArguments());

        assertThat(users.count()).isEqualTo(5);
    }
}
