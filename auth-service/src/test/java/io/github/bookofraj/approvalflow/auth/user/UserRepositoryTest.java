package io.github.bookofraj.approvalflow.auth.user;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.bookofraj.approvalflow.auth.PostgresTestConfiguration;
import jakarta.persistence.EntityManagerFactory;
import java.util.Set;
import java.util.stream.Collectors;
import org.hibernate.SessionFactory;
import org.hibernate.stat.Statistics;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jpa.test.autoconfigure.TestEntityManager;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.testcontainers.junit.jupiter.Testcontainers;

@DataJpaTest(properties = "spring.jpa.properties.hibernate.generate_statistics=true")
@Import(PostgresTestConfiguration.class)
@Testcontainers(disabledWithoutDocker = true)
class UserRepositoryTest {

    private final UserRepository users;
    private final RoleRepository roles;
    private final TestEntityManager entityManager;
    private final JdbcTemplate jdbc;
    private final Statistics statistics;

    @Autowired
    UserRepositoryTest(
            UserRepository users,
            RoleRepository roles,
            TestEntityManager entityManager,
            JdbcTemplate jdbc,
            EntityManagerFactory entityManagerFactory) {
        this.users = users;
        this.roles = roles;
        this.entityManager = entityManager;
        this.jdbc = jdbc;
        this.statistics = entityManagerFactory.unwrap(SessionFactory.class).getStatistics();
    }

    @ParameterizedTest
    @CsvSource({
        "EMPLOYEE, EXPENSE_CREATE EXPENSE_VIEW_OWN",
        "MANAGER, EXPENSE_VIEW_TEAM EXPENSE_APPROVE",
        "FINANCE, EXPENSE_VIEW_ALL EXPENSE_PAY",
        "ADMIN, EXPENSE_VIEW_ALL USER_READ USER_MANAGE"
    })
    void eachRoleHasExactlyItsPermissions(String roleName, String expectedPermissions) {
        Role role = roles.findByNameIn(Set.of(roleName)).iterator().next();

        assertThat(permissionNames(role)).containsExactlyInAnyOrder(expectedPermissions.split(" "));
    }

    @Test
    void onlyTheFourKnownRolesExist() {
        assertThat(roles.findAll()).extracting(Role::getName)
                .containsExactlyInAnyOrder("EMPLOYEE", "MANAGER", "FINANCE", "ADMIN");
    }

    @Test
    void loadsUserWithRolesAndPermissionsInOneQuery() {
        saveUser("carol@example.com", "MANAGER", "EMPLOYEE");
        entityManager.flush();
        entityManager.clear();
        statistics.clear();

        User carol = users.findWithRolesByEmail("carol@example.com").orElseThrow();

        assertThat(carol.getRoles()).flatExtracting(UserRepositoryTest::permissionNames)
                .containsExactlyInAnyOrder(
                        "EXPENSE_VIEW_TEAM", "EXPENSE_APPROVE", "EXPENSE_CREATE", "EXPENSE_VIEW_OWN");
        assertThat(statistics.getPrepareStatementCount()).isEqualTo(1);
    }

    @Test
    void newUserIsEnabledAndHasACreationTime() {
        User carol = saveUser("carol@example.com", "EMPLOYEE");

        assertThat(carol.isEnabled()).isTrue();
        assertThat(carol.getCreatedAt()).isNotNull();
    }

    @Test
    void rejectsDuplicateEmailRegardlessOfCase() {
        saveUser("carol@example.com", "EMPLOYEE");

        assertThatExceptionOfType(DataIntegrityViolationException.class)
                .isThrownBy(() -> saveUser("Carol@Example.com", "EMPLOYEE"))
                .withMessageContaining("uq_users_email");
    }

    @Test
    void databaseRejectsEmailThatIsNotLowercase() {
        User carol = saveUser("carol@example.com", "EMPLOYEE");

        assertThatThrownBy(() -> jdbc.update("UPDATE users SET email = 'Carol@example.com' WHERE id = ?", carol.getId()))
                .isInstanceOf(DataIntegrityViolationException.class)
                .hasMessageContaining("ck_users_email_lowercase");
    }

    @Test
    void databaseRejectsUserAsTheirOwnManager() {
        User carol = saveUser("carol@example.com", "EMPLOYEE");

        assertThatThrownBy(() -> jdbc.update("UPDATE users SET manager_id = id WHERE id = ?", carol.getId()))
                .isInstanceOf(DataIntegrityViolationException.class)
                .hasMessageContaining("ck_users_not_own_manager");
    }

    private User saveUser(String email, String... roleNames) {
        return users.saveAndFlush(new User(email, "Carol", "hash", null, roles.findByNameIn(Set.of(roleNames))));
    }

    private static Set<String> permissionNames(Role role) {
        return role.getPermissions().stream().map(Permission::getName).collect(Collectors.toSet());
    }
}
