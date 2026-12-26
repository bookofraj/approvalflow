package io.github.bookofraj.approvalflow.auth.login;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import io.github.bookofraj.approvalflow.auth.ApiIntegrationTest;
import io.github.bookofraj.approvalflow.security.JwtVerifier;
import io.github.bookofraj.approvalflow.security.TokenBlacklist;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.ResultActions;

class LogoutTest extends ApiIntegrationTest {

    private static final long ACCESS_TOKEN_TTL_MILLIS = TimeUnit.MINUTES.toMillis(15);

    @Autowired
    private StringRedisTemplate redis;

    @Autowired
    private JwtVerifier jwtVerifier;

    @Test
    void logoutBlacklistsTheAccessTokenUntilItExpires() throws Exception {
        Session session = logIn("alice");
        Session other = logIn("alice");

        logout(session, null).andExpect(status().isNoContent());

        assertThat(redis.getExpire(blacklistKey(session), TimeUnit.MILLISECONDS))
                .isPositive()
                .isLessThanOrEqualTo(ACCESS_TOKEN_TTL_MILLIS);
        assertThat(redis.hasKey(blacklistKey(other))).isFalse();
    }

    @Test
    void logoutWithARefreshTokenEndsOnlyThatSession() throws Exception {
        Session phone = logIn("alice");
        Session laptop = logIn("alice");

        logout(phone, phone.refreshToken()).andExpect(status().isNoContent());

        refresh(phone.refreshToken()).andExpect(status().isUnauthorized());
        refresh(laptop.refreshToken()).andExpect(status().isOk());
    }

    @Test
    void logoutWithAnAlreadyRotatedTokenStillEndsTheSession() throws Exception {
        Session session = logIn("alice");
        Session refreshed = session(refresh(session.refreshToken()));

        logout(refreshed, session.refreshToken()).andExpect(status().isNoContent());

        refresh(refreshed.refreshToken()).andExpect(status().isUnauthorized());
    }

    @Test
    void logoutIgnoresAnotherUsersRefreshToken() throws Exception {
        Session alice = logIn("alice");
        Session bob = logIn("bob");

        logout(alice, bob.refreshToken()).andExpect(status().isNoContent());

        assertThat(redis.hasKey(blacklistKey(alice))).isTrue();
        refresh(bob.refreshToken()).andExpect(status().isOk());
    }

    @Test
    void logoutIgnoresAnUnknownRefreshToken() throws Exception {
        Session session = logIn("alice");

        logout(session, "made-up-token").andExpect(status().isNoContent());

        assertThat(redis.hasKey(blacklistKey(session))).isTrue();
    }

    @Test
    void logoutAllEndsEverySessionOfThatUserOnly() throws Exception {
        Session phone = logIn("alice");
        Session laptop = logIn("alice");
        Session bob = logIn("bob");

        mockMvc.perform(post("/api/auth/logout-all").with(bearer(phone.accessToken())))
                .andExpect(status().isNoContent());

        assertThat(redis.hasKey(blacklistKey(phone))).isTrue();
        refresh(phone.refreshToken()).andExpect(status().isUnauthorized());
        refresh(laptop.refreshToken()).andExpect(status().isUnauthorized());
        refresh(bob.refreshToken()).andExpect(status().isOk());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/auth/logout", "/api/auth/logout-all"})
    void logoutWithoutAnAccessTokenIsUnauthorized(String path) throws Exception {
        mockMvc.perform(post(path)).andExpect(status().isUnauthorized());
    }

    private Session logIn(String demoUser) throws Exception {
        return session(login(demoUser + "@approvalflow.dev", DEMO_PASSWORD));
    }

    private static Session session(ResultActions result) throws Exception {
        String body = result.andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return new Session(JsonPath.read(body, "$.accessToken"), JsonPath.read(body, "$.refreshToken"));
    }

    /** Sends no request body at all when {@code refreshToken} is null. */
    private ResultActions logout(Session session, String refreshToken) throws Exception {
        var request = post("/api/auth/logout").with(bearer(session.accessToken()));
        if (refreshToken != null) {
            request.contentType(MediaType.APPLICATION_JSON).content(refreshTokenJson(refreshToken));
        }
        return mockMvc.perform(request);
    }

    private ResultActions refresh(String refreshToken) throws Exception {
        return mockMvc.perform(post("/api/auth/refresh")
                .contentType(MediaType.APPLICATION_JSON)
                .content(refreshTokenJson(refreshToken)));
    }

    private static String refreshTokenJson(String refreshToken) {
        return "{\"refreshToken\": \"" + refreshToken + "\"}";
    }

    private String blacklistKey(Session session) {
        return TokenBlacklist.key(jwtVerifier.verifyAccessToken(session.accessToken()).tokenId());
    }

    private record Session(String accessToken, String refreshToken) {
    }
}
