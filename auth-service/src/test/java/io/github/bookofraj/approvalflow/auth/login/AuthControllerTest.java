package io.github.bookofraj.approvalflow.auth.login;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import io.github.bookofraj.approvalflow.auth.ApiIntegrationTest;
import io.github.bookofraj.approvalflow.auth.config.JwtProperties;
import io.github.bookofraj.approvalflow.auth.config.SigningKeys;
import io.github.bookofraj.approvalflow.auth.user.User;
import io.github.bookofraj.approvalflow.auth.user.UserRepository;
import io.github.bookofraj.approvalflow.security.AuthUser;
import io.github.bookofraj.approvalflow.security.JwtIssuer;
import io.github.bookofraj.approvalflow.security.JwtVerifier;
import java.time.Clock;
import java.time.Duration;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;

class AuthControllerTest extends ApiIntegrationTest {

    @Autowired
    private JwtIssuer jwtIssuer;

    @Autowired
    private JwtVerifier jwtVerifier;

    @Autowired
    private SigningKeys signingKeys;

    @Autowired
    private JwtProperties jwtProperties;

    @Autowired
    private UserRepository users;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Test
    void loginIssuesTokenDescribingTheUser() throws Exception {
        String body = login("alice@approvalflow.dev", DEMO_PASSWORD)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900))
                .andReturn().getResponse().getContentAsString();

        AuthUser user = jwtVerifier.verifyAccessToken(JsonPath.read(body, "$.accessToken")).user();
        assertThat(user.email()).isEqualTo("alice@approvalflow.dev");
        assertThat(user.managerId())
                .isEqualTo(users.findByEmail("manager@approvalflow.dev").orElseThrow().getId());
        assertThat(user.roles()).containsExactly("EMPLOYEE");
        assertThat(user.permissions()).containsExactlyInAnyOrder("EXPENSE_CREATE", "EXPENSE_VIEW_OWN");
    }

    @Test
    void loginIgnoresEmailCase() throws Exception {
        login("Alice@ApprovalFlow.dev", DEMO_PASSWORD).andExpect(status().isOk());
    }

    @Test
    void everyFailedLoginLooksTheSame() throws Exception {
        User disabled = new User("disabled@example.com", "Disabled", passwordEncoder.encode(DEMO_PASSWORD), null, Set.of());
        disabled.setEnabled(false);
        users.save(disabled);

        String wrongPassword = failedLoginBody("alice@approvalflow.dev", "wrong-password");

        assertThat(wrongPassword).contains("Invalid email or password");
        assertThat(failedLoginBody("nobody@example.com", DEMO_PASSWORD)).isEqualTo(wrongPassword);
        assertThat(failedLoginBody("disabled@example.com", DEMO_PASSWORD)).isEqualTo(wrongPassword);
    }

    @Test
    void loginReportsInvalidFields() throws Exception {
        login("", "")
                .andExpect(status().isBadRequest())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.errors.email").value("must not be blank"))
                .andExpect(jsonPath("$.errors.password").value("must not be blank"));
    }

    @Test
    void malformedJsonIsABadRequest() throws Exception {
        mockMvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON).content("{"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON));
    }

    @Test
    void loginWorksEvenWithAnInvalidTokenAttached() throws Exception {
        mockMvc.perform(post("/api/auth/login").with(bearer("not-a-jwt"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email": "alice@approvalflow.dev", "password": "Password@123"}"""))
                .andExpect(status().isOk());
    }

    @Test
    void meDescribesTheCaller() throws Exception {
        mockMvc.perform(get("/api/auth/me").with(as("manager")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("manager@approvalflow.dev"))
                .andExpect(jsonPath("$.managerId").value(nullValue()))
                .andExpect(jsonPath("$.roles", containsInAnyOrder("MANAGER", "EMPLOYEE")));
    }

    @Test
    void meWithoutTokenIsUnauthorized() throws Exception {
        mockMvc.perform(get("/api/auth/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", "Bearer"))
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.instance").value("/api/auth/me"))
                .andExpect(jsonPath("$.properties").doesNotExist());
    }

    @Test
    void meWithExpiredTokenIsUnauthorized() throws Exception {
        AuthUser alice = new AuthUser(4L, "alice@approvalflow.dev", "Alice", null, Set.of(), Set.of());
        Clock anHourAgo = Clock.offset(Clock.systemUTC(), Duration.ofHours(-1));
        String expired = new JwtIssuer(signingKeys.current(), jwtProperties.accessTokenTtl(), anHourAgo)
                .issueAccessToken(alice);

        mockMvc.perform(get("/api/auth/me").with(bearer(expired))).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/auth/me").with(bearer(jwtIssuer.issueAccessToken(alice))))
                .andExpect(status().isOk());
    }

    private String failedLoginBody(String email, String password) throws Exception {
        return login(email, password)
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON))
                .andReturn().getResponse().getContentAsString();
    }
}
