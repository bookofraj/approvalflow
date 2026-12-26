package io.github.bookofraj.approvalflow.gateway;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("jwt")
public record JwtProperties(String secret) {
}
