package io.github.bookofraj.approvalflow.auth.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * @param privateKey PEM (PKCS #8) RSA key that signs access tokens. If blank, one is generated at startup
 * @param previousPublicKey optional PEM public key that was replaced recently, so its tokens stay valid
 */
@ConfigurationProperties("jwt")
public record JwtProperties(String privateKey, String previousPublicKey, Duration accessTokenTtl) {
}
