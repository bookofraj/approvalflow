package io.github.bookofraj.approvalflow.auth;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.testcontainers.junit.jupiter.Testcontainers;

/** Base for tests that call the API through the real security chain, using the demo users. */
@SpringBootTest
@AutoConfigureMockMvc
@Import({PostgresTestConfiguration.class, RedisTestConfiguration.class})
@Testcontainers(disabledWithoutDocker = true)
public abstract class ApiIntegrationTest {

    protected static final String DEMO_PASSWORD = "Password@123";

    @Autowired
    protected MockMvc mockMvc;

    protected ResultActions login(String email, String password) throws Exception {
        return mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email": "%s", "password": "%s"}""".formatted(email, password)));
    }

    /** Logs in as a demo user and adds their access token to a request. */
    protected RequestPostProcessor as(String demoUser) throws Exception {
        String body = login(demoUser + "@approvalflow.dev", DEMO_PASSWORD)
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return bearer(JsonPath.read(body, "$.accessToken"));
    }

    protected static RequestPostProcessor bearer(String token) {
        return request -> {
            request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer " + token);
            return request;
        };
    }
}
