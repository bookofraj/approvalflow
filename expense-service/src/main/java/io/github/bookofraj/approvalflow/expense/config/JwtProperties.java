package io.github.bookofraj.approvalflow.expense.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("jwt")
public record JwtProperties(String secret) {
}
