package io.github.bookofraj.approvalflow.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;

/** Nothing listens on port 1, so every Redis command fails. */
@TestPropertySource(properties = {"spring.data.redis.host=127.0.0.1", "spring.data.redis.port=1"})
class GatewayWithoutRedisTest extends GatewayTest {

    @Test
    void requestsWithATokenAreRefused() {
        getWithToken("/api/expenses", tokenFor(1))
                .expectStatus().isEqualTo(HttpStatus.SERVICE_UNAVAILABLE)
                .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON);

        assertThat(EXPENSE_SERVICE.requests()).isEmpty();
    }

    @Test
    void loginStillWorks() {
        login().expectStatus().isOk();
    }
}
