package io.github.bookofraj.approvalflow.expense;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import io.github.bookofraj.approvalflow.security.AuthUser;
import io.github.bookofraj.approvalflow.security.JwksTestServer;
import io.github.bookofraj.approvalflow.security.JwtIssuer;
import io.github.bookofraj.approvalflow.security.RsaKeys;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Base for tests that call the API through the real security chain. Every test gets its own users, with
 * the permissions their roles have in auth-service, so tests don't see each other's expenses.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Import(PostgresTestConfiguration.class)
@Testcontainers(disabledWithoutDocker = true)
abstract class ExpenseApiTest {

    // Stand in for auth-service: one issues the tokens, the other publishes the key that verifies them.
    private static final KeyPair KEY_PAIR = RsaKeys.generate();
    private static final JwtIssuer ISSUER = new JwtIssuer(KEY_PAIR, Duration.ofMinutes(15), Clock.systemUTC());
    private static final JwksTestServer JWKS_SERVER = new JwksTestServer(KEY_PAIR);

    private static final AtomicLong NEXT_USER_ID = new AtomicLong(1);

    private static final Set<String> EMPLOYEE = Set.of("EXPENSE_CREATE", "EXPENSE_VIEW_OWN");
    private static final Set<String> MANAGER = Set.of("EXPENSE_VIEW_TEAM", "EXPENSE_APPROVE");
    private static final Set<String> FINANCE = Set.of("EXPENSE_VIEW_ALL", "EXPENSE_PAY");
    private static final Set<String> ADMIN = Set.of("EXPENSE_VIEW_ALL", "USER_READ", "USER_MANAGE");

    @Autowired
    protected MockMvc mockMvc;

    protected AuthUser manager;
    protected AuthUser otherManager;
    protected AuthUser alice;
    protected AuthUser bob;
    protected AuthUser finance;
    protected AuthUser admin;

    @DynamicPropertySource
    static void useJwksServer(DynamicPropertyRegistry registry) {
        registry.add("jwt.jwks-url", JWKS_SERVER::url);
    }

    @BeforeEach
    void createUsers() {
        manager = user(null, MANAGER);
        otherManager = user(null, MANAGER);
        alice = user(manager.id(), EMPLOYEE);
        bob = user(manager.id(), EMPLOYEE);
        finance = user(null, FINANCE);
        admin = user(null, ADMIN);
    }

    protected static AuthUser user(Long managerId, Set<String> permissions) {
        long id = NEXT_USER_ID.getAndIncrement();
        return new AuthUser(id, "user" + id + "@example.com", "User " + id, managerId, Set.of(), permissions);
    }

    protected ResultActions getAs(AuthUser user, String path) throws Exception {
        return mockMvc.perform(get(path).header(HttpHeaders.AUTHORIZATION, bearer(user)));
    }

    /** @param json the request body, or {@code null} to send none */
    protected ResultActions postAs(AuthUser user, String path, String json) throws Exception {
        var request = post(path).header(HttpHeaders.AUTHORIZATION, bearer(user));
        if (json != null) {
            request.contentType(MediaType.APPLICATION_JSON).content(json);
        }
        return mockMvc.perform(request);
    }

    protected ResultActions act(AuthUser user, long expenseId, String action) throws Exception {
        String json = action.equals("reject") ? "{\"comment\": \"No receipt\"}" : null;
        return postAs(user, "/api/expenses/" + expenseId + "/" + action, json);
    }

    /** Submits an expense and returns its id. */
    protected long submit(AuthUser employee) throws Exception {
        String body = postAs(employee, "/api/expenses", """
                {"title": "Train to Pune", "amount": 125.50}""")
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.<Number>read(body, "$.id").longValue();
    }

    private static String bearer(AuthUser user) {
        return "Bearer " + ISSUER.issueAccessToken(user);
    }
}
