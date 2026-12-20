package io.github.bookofraj.approvalflow.auth.demo;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.bookofraj.approvalflow.auth.PostgresTestConfiguration;
import io.github.bookofraj.approvalflow.auth.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.testcontainers.junit.jupiter.Testcontainers;

@SpringBootTest(properties = "SEED_DEMO_DATA=false")
@Import(PostgresTestConfiguration.class)
@Testcontainers(disabledWithoutDocker = true)
class DemoDataDisabledTest {

    private final UserRepository users;

    @Autowired
    DemoDataDisabledTest(UserRepository users) {
        this.users = users;
    }

    @Test
    void createsNoUsers() {
        assertThat(users.count()).isZero();
    }
}
