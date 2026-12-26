package io.github.bookofraj.approvalflow.auth.token;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import io.github.bookofraj.approvalflow.auth.ApiIntegrationTest;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class JwksControllerTest extends ApiIntegrationTest {

    @Test
    void publishesTheSigningKeyWithoutItsPrivateParts() throws Exception {
        String body = mockMvc.perform(get("/.well-known/jwks.json"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        List<Map<String, String>> keys = JsonPath.read(body, "$.keys");
        assertThat(keys).singleElement().satisfies(key -> {
            // An RSA private key would add d, p, q, dp, dq and qi.
            assertThat(key).containsOnlyKeys("kty", "n", "e", "kid", "alg", "use");
            assertThat(key).containsEntry("kty", "RSA").containsEntry("alg", "RS256").containsEntry("use", "sig");
            assertThat(keyIdOfAFreshToken()).isEqualTo(key.get("kid"));
        });
    }

    private String keyIdOfAFreshToken() throws Exception {
        String body = login("alice@approvalflow.dev", DEMO_PASSWORD).andReturn().getResponse().getContentAsString();
        String header = JsonPath.<String>read(body, "$.accessToken").split("\\.")[0];
        return JsonPath.read(new String(Base64.getUrlDecoder().decode(header), StandardCharsets.UTF_8), "$.kid");
    }
}
