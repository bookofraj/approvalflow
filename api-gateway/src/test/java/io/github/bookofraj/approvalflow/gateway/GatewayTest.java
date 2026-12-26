package io.github.bookofraj.approvalflow.gateway;

import io.github.bookofraj.approvalflow.security.AuthUser;
import io.github.bookofraj.approvalflow.security.JwtService;
import java.time.Clock;
import java.time.Duration;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;

/** Base for tests that send real HTTP requests through the gateway to stub services. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureWebTestClient
abstract class GatewayTest {

    protected static final StubService AUTH_SERVICE = new StubService("auth-service");
    protected static final StubService EXPENSE_SERVICE = new StubService("expense-service");

    private static final Duration TOKEN_TTL = Duration.ofMinutes(15);

    @Autowired
    protected WebTestClient client;

    @Autowired
    private JwtProperties jwtProperties;

    /** Replaces Eureka with a fixed list, so {@code lb://} routes work as they do in production. */
    @DynamicPropertySource
    static void registerStubServices(DynamicPropertyRegistry registry) {
        String instances = "spring.cloud.discovery.client.simple.instances.";
        registry.add(instances + "auth-service[0].uri", AUTH_SERVICE::uri);
        registry.add(instances + "expense-service[0].uri", EXPENSE_SERVICE::uri);
    }

    @BeforeEach
    void forgetEarlierRequests() {
        AUTH_SERVICE.requests().clear();
        EXPENSE_SERVICE.requests().clear();
    }

    protected String tokenFor(long userId) {
        return issueToken(userId, Clock.systemUTC());
    }

    protected String expiredTokenFor(long userId) {
        return issueToken(userId, Clock.offset(Clock.systemUTC(), TOKEN_TTL.plusMinutes(1).negated()));
    }

    private String issueToken(long userId, Clock clock) {
        return new JwtService(jwtProperties.secret(), TOKEN_TTL, clock).issueAccessToken(
                new AuthUser(userId, "user@example.com", "User", null, Set.of(), Set.of()));
    }

    protected WebTestClient.ResponseSpec getWithToken(String path, String token) {
        return client.get().uri(path).header(HttpHeaders.AUTHORIZATION, "Bearer " + token).exchange();
    }

    protected WebTestClient.ResponseSpec login() {
        return client.post().uri("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON).bodyValue("{}")
                .exchange();
    }
}
