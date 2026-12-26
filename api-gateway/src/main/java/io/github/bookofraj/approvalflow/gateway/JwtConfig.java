package io.github.bookofraj.approvalflow.gateway;

import io.github.bookofraj.approvalflow.security.JwksClient;
import io.github.bookofraj.approvalflow.security.JwtVerifier;
import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
class JwtConfig {

    @Bean
    JwtVerifier jwtVerifier(JwtProperties properties) {
        Clock clock = Clock.systemUTC();
        return new JwtVerifier(new JwksClient(properties.jwksUrl(), clock), clock);
    }
}
