package io.github.bookofraj.approvalflow.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Nothing listens on port 1, so the public keys can't be fetched. */
class GatewayWithoutKeysTest extends GatewayTest {

    @DynamicPropertySource
    static void breakJwksUrl(DynamicPropertyRegistry registry) {
        registry.add("jwt.jwks-url", () -> "http://127.0.0.1:1/jwks.json");
    }

    @Test
    void requestsWithATokenAreRefused() {
        getWithToken("/api/expenses", tokenFor(1))
                .expectStatus().isEqualTo(HttpStatus.SERVICE_UNAVAILABLE)
                .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON);

        assertThat(EXPENSE_SERVICE.requests()).isEmpty();
    }
}
