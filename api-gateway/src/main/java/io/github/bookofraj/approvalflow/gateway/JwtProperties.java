package io.github.bookofraj.approvalflow.gateway;

import java.net.URI;
import org.springframework.boot.context.properties.ConfigurationProperties;

/** @param jwksUrl where auth-service publishes the public keys that verify access tokens */
@ConfigurationProperties("jwt")
public record JwtProperties(URI jwksUrl) {
}
