package io.github.bookofraj.approvalflow.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.bookofraj.approvalflow.security.JwtVerifier;
import io.github.bookofraj.approvalflow.security.TokenBlacklist;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.util.ClassUtils;
import org.testcontainers.junit.jupiter.Testcontainers;

@Import(RedisTestConfiguration.class)
@Testcontainers(disabledWithoutDocker = true)
class GatewayRoutingAndSecurityTest extends GatewayTest {

    @Autowired
    private ReactiveStringRedisTemplate redis;

    @Autowired
    private JwtVerifier jwtVerifier;

    /** Gives every test full rate limit buckets and an empty blacklist. */
    @BeforeEach
    void clearRedis() {
        redis.execute(connection -> connection.serverCommands().flushAll()).blockLast();
    }

    @ParameterizedTest
    @CsvSource({
            "/api/auth/me, auth-service",
            "/api/admin/users/5, auth-service",
            "/api/expenses, expense-service",
            "/api/expenses/7/history, expense-service"})
    void routesRequestsWithTheirTokenToTheRightService(String path, String service) {
        String token = tokenFor(1);

        getWithToken(path, token).expectStatus().isOk().expectBody(String.class).isEqualTo(service);

        StubService stub = service.equals("auth-service") ? AUTH_SERVICE : EXPENSE_SERVICE;
        assertThat(stub.requests()).containsExactly(new StubService.ReceivedRequest(path, "Bearer " + token));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/auth/login", "/api/auth/refresh"})
    void loginAndRefreshNeedNoToken(String path) {
        client.post().uri(path).exchange().expectStatus().isOk();
        client.post().uri(path).header(HttpHeaders.AUTHORIZATION, "Bearer not-a-jwt").exchange()
                .expectStatus().isOk();
    }

    @Test
    void onlyPostIsPublic() {
        client.get().uri("/api/auth/login").exchange().expectStatus().isUnauthorized();
    }

    @Test
    void requestsWithoutAValidTokenNeverReachAService() {
        expectUnauthorized(client.get().uri("/api/expenses").exchange());
        expectUnauthorized(client.get().uri("/api/expenses")
                .header(HttpHeaders.AUTHORIZATION, "Basic dXNlcjpwYXNz").exchange());
        expectUnauthorized(getWithToken("/api/expenses", "not-a-jwt"));
        expectUnauthorized(getWithToken("/api/expenses", expiredTokenFor(1)));

        assertThat(EXPENSE_SERVICE.requests()).isEmpty();
    }

    @Test
    void blacklistedTokenIsRejectedWhileTheUsersOtherTokensWork() {
        String loggedOut = tokenFor(1);
        String other = tokenFor(1);
        String key = TokenBlacklist.key(jwtVerifier.verifyAccessToken(loggedOut).tokenId());
        redis.opsForValue().set(key, "revoked").block();

        expectUnauthorized(getWithToken("/api/expenses", loggedOut));
        assertThat(EXPENSE_SERVICE.requests()).isEmpty();

        getWithToken("/api/expenses", other).expectStatus().isOk();
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/unknown", "/.well-known/jwks.json"})
    void otherPathsAreNotFound(String path) {
        getWithToken(path, tokenFor(1))
                .expectStatus().isNotFound()
                .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON);
    }

    @Test
    void burstOfLoginsIsLimitedEvenWithForgedAddresses() {
        List<Integer> statuses = new ArrayList<>();
        for (int i = 0; i < 15; i++) {
            statuses.add(client.post().uri("/api/auth/login")
                    .header("X-Forwarded-For", "203.0.113." + i)
                    .exchange()
                    .returnResult(String.class).getStatus().value());
        }

        assertThat(statuses.subList(0, 10)).containsOnly(200);
        assertThat(statuses).contains(429);
        login().expectStatus().isEqualTo(HttpStatus.TOO_MANY_REQUESTS)
                .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .expectBody().jsonPath("$.status").isEqualTo(429);
    }

    @Test
    void aUserReachingTheirLimitDoesNotAffectOthers() {
        String busyUser = tokenFor(1);

        // Many more than the burst of 40, because the bucket refills while the requests are sent.
        boolean limited = false;
        for (int i = 0; i < 400 && !limited; i++) {
            limited = getWithToken("/api/expenses", busyUser)
                    .returnResult(String.class).getStatus().value() == 429;
        }

        assertThat(limited).isTrue();
        assertThat(EXPENSE_SERVICE.requests()).hasSizeGreaterThanOrEqualTo(40);
        getWithToken("/api/expenses", tokenFor(2)).expectStatus().isOk();
    }

    @Test
    void healthIsPublic() {
        client.get().uri("/actuator/health").exchange()
                .expectStatus().isOk()
                .expectBody().jsonPath("$.status").isEqualTo("UP");
    }

    @Test
    void commonSecurityBringsNoServletClassesIntoTheGateway() {
        assertThat(ClassUtils.isPresent("jakarta.servlet.Filter", null)).isFalse();
        assertThat(ClassUtils.isPresent("org.springframework.security.web.SecurityFilterChain", null)).isFalse();
    }

    private static void expectUnauthorized(WebTestClient.ResponseSpec response) {
        response.expectStatus().isUnauthorized()
                .expectHeader().valueEquals(HttpHeaders.WWW_AUTHENTICATE, "Bearer")
                .expectHeader().contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .expectBody().jsonPath("$.detail").isEqualTo("A valid access token is required");
    }
}
