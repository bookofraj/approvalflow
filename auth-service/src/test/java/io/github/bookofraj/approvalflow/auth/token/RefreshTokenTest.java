package io.github.bookofraj.approvalflow.auth.token;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import io.github.bookofraj.approvalflow.auth.ApiIntegrationTest;
import io.github.bookofraj.approvalflow.auth.admin.UserAdminService;
import io.github.bookofraj.approvalflow.auth.user.RoleRepository;
import io.github.bookofraj.approvalflow.auth.user.User;
import io.github.bookofraj.approvalflow.auth.user.UserRepository;
import io.github.bookofraj.approvalflow.security.JwtVerifier;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.ResultActions;

class RefreshTokenTest extends ApiIntegrationTest {

    private static final Long SOME_ADMIN_ID = -1L;

    @Autowired
    private UserRepository users;

    @Autowired
    private RoleRepository roles;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private UserAdminService userAdminService;

    @Autowired
    private JwtVerifier jwtVerifier;

    @Autowired
    private JdbcTemplate jdbc;

    private User user;

    @BeforeEach
    void createUser() {
        user = users.save(new User(
                UUID.randomUUID() + "@example.com", "Carol", passwordEncoder.encode(DEMO_PASSWORD), null,
                roles.findByNameIn(Set.of("EMPLOYEE"))));
    }

    @Test
    void refreshReplacesBothTokens() throws Exception {
        String first = logIn();

        String body = refresh(first)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900))
                .andReturn().getResponse().getContentAsString();

        String second = JsonPath.read(body, "$.refreshToken");
        assertThat(second).isNotEqualTo(first);
        assertThat(jwtVerifier.verifyAccessToken(JsonPath.read(body, "$.accessToken")).user().id())
                .isEqualTo(user.getId());
        refresh(second).andExpect(status().isOk());
    }

    @Test
    void replayingAnOldTokenRevokesTheWholeFamily() throws Exception {
        String first = logIn();
        String second = refreshToken(refresh(first));
        String third = refreshToken(refresh(second));

        refresh(first).andExpect(status().isUnauthorized());

        refresh(third).andExpect(status().isUnauthorized());
        assertThat(liveTokens()).isZero();
    }

    @Test
    void replayLeavesOtherLoginsAlone() throws Exception {
        String phone = logIn();
        String laptop = logIn();
        refresh(phone).andExpect(status().isOk());

        refresh(phone).andExpect(status().isUnauthorized());

        refresh(laptop).andExpect(status().isOk());
    }

    @RepeatedTest(10)
    void onlyOneOfTwoSimultaneousRefreshesSucceeds() throws Exception {
        String token = logIn();

        List<Integer> statuses = runTogether(() -> refreshStatus(token), () -> refreshStatus(token));

        assertThat(statuses).containsExactlyInAnyOrder(200, 401);
    }

    @RepeatedTest(20)
    void replayDuringARefreshLeavesNoLiveToken() throws Exception {
        String old = logIn();
        String current = refreshToken(refresh(old));

        List<Integer> statuses = runTogether(() -> refreshStatus(old), () -> refreshStatus(current));

        assertThat(statuses.getFirst()).isEqualTo(401);
        assertThat(liveTokens()).isZero();
    }

    @RepeatedTest(20)
    void disablingAUserDuringARefreshLeavesNoLiveToken() throws Exception {
        String token = logIn();

        runTogether(
                () -> refreshStatus(token),
                () -> userAdminService.updateEnabled(user.getId(), false, SOME_ADMIN_ID));

        assertThat(liveTokens()).isZero();
    }

    @Test
    void disablingAUserRevokesTheirTokensForGood() throws Exception {
        String token = logIn();

        userAdminService.updateEnabled(user.getId(), false, SOME_ADMIN_ID);
        refresh(token).andExpect(status().isUnauthorized());

        userAdminService.updateEnabled(user.getId(), true, SOME_ADMIN_ID);
        refresh(token).andExpect(status().isUnauthorized());
    }

    @Test
    void expiredTokenIsRejected() throws Exception {
        String token = logIn();
        assertThat(jdbc.queryForObject(
                "SELECT expires_at - created_at = INTERVAL '7 days' FROM refresh_tokens WHERE user_id = ?",
                Boolean.class, user.getId())).isTrue();

        jdbc.update("UPDATE refresh_tokens SET expires_at = now() - INTERVAL '1 second' WHERE user_id = ?", user.getId());

        refresh(token).andExpect(status().isUnauthorized());
    }

    @Test
    void unknownTokenIsRejected() throws Exception {
        refresh("made-up-token")
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.detail").value("Invalid or expired refresh token"));
    }

    @Test
    void blankTokenIsABadRequest() throws Exception {
        refresh("").andExpect(status().isBadRequest()).andExpect(jsonPath("$.errors.refreshToken").exists());
    }

    @Test
    void refreshPicksUpChangedRoles() throws Exception {
        String token = logIn();
        userAdminService.updateRoles(user.getId(), Set.of("FINANCE"), SOME_ADMIN_ID);

        String body = refresh(token).andReturn().getResponse().getContentAsString();

        assertThat(jwtVerifier.verifyAccessToken(JsonPath.read(body, "$.accessToken")).user().roles())
                .containsExactly("FINANCE");
    }

    @Test
    void onlyTheHashIsStored() throws Exception {
        String token = logIn();

        String row = jdbc.queryForObject(
                "SELECT t::text FROM refresh_tokens t WHERE user_id = ?", String.class, user.getId());

        assertThat(row).doesNotContain(token).containsPattern("[0-9a-f]{64}");
    }

    private String logIn() throws Exception {
        return refreshToken(login(user.getEmail(), DEMO_PASSWORD));
    }

    private ResultActions refresh(String token) throws Exception {
        return mockMvc.perform(post("/api/auth/refresh")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"refreshToken\": \"" + token + "\"}"));
    }

    private int refreshStatus(String token) throws Exception {
        return refresh(token).andReturn().getResponse().getStatus();
    }

    private static String refreshToken(ResultActions result) throws Exception {
        String body = result.andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.refreshToken");
    }

    private int liveTokens() {
        return jdbc.queryForObject(
                "SELECT count(*) FROM refresh_tokens WHERE user_id = ? AND revoked_at IS NULL",
                Integer.class, user.getId());
    }

    /** Starts both actions at the same moment and returns their results in order. */
    private static <T> List<T> runTogether(Callable<? extends T> first, Callable<? extends T> second) throws Exception {
        CyclicBarrier start = new CyclicBarrier(2);
        try (ExecutorService executor = Executors.newFixedThreadPool(2)) {
            Future<T> one = executor.submit(() -> {
                start.await();
                return first.call();
            });
            Future<T> two = executor.submit(() -> {
                start.await();
                return second.call();
            });
            return List.of(one.get(), two.get());
        }
    }
}
