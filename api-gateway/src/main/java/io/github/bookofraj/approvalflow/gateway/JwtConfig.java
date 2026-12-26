package io.github.bookofraj.approvalflow.gateway;

import io.github.bookofraj.approvalflow.security.JwtService;
import java.time.Clock;
import java.time.Duration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
class JwtConfig {

    @Bean
    JwtService jwtService(JwtProperties properties) {
        // The lifetime only matters when issuing tokens, and the gateway only verifies them.
        return new JwtService(properties.secret(), Duration.ZERO, Clock.systemUTC());
    }
}
