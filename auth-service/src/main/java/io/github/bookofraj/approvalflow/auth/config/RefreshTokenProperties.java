package io.github.bookofraj.approvalflow.auth.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("refresh-token")
public record RefreshTokenProperties(Duration ttl) {
}
