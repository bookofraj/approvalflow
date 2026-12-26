package io.github.bookofraj.approvalflow.auth.config;

import io.github.bookofraj.approvalflow.security.JwtAuthenticationFilter;
import io.github.bookofraj.approvalflow.security.JwtIssuer;
import io.github.bookofraj.approvalflow.security.JwtVerifier;
import io.github.bookofraj.approvalflow.security.ProblemDetailSecurityHandler;
import jakarta.servlet.DispatcherType;
import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import tools.jackson.databind.json.JsonMapper;

@Configuration(proxyBeanMethods = false)
@EnableMethodSecurity
class SecurityConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, JwtVerifier jwtVerifier, JsonMapper jsonMapper) {
        ProblemDetailSecurityHandler problemHandler = new ProblemDetailSecurityHandler(jsonMapper);
        return http
                // Tokens travel in a header, not a cookie, so browsers can't be tricked into sending them.
                .csrf(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(requests -> requests
                        // The original request was already authorized; this is Tomcat rendering its error.
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/auth/login", "/api/auth/refresh").permitAll()
                        .requestMatchers(HttpMethod.GET, "/actuator/health", "/.well-known/jwks.json").permitAll()
                        .anyRequest().authenticated())
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(problemHandler)
                        .accessDeniedHandler(problemHandler))
                // Created here rather than as a bean, so Boot doesn't also register it as a plain servlet filter.
                .addFilterBefore(
                        new JwtAuthenticationFilter(jwtVerifier, problemHandler), UsernamePasswordAuthenticationFilter.class)
                .build();
    }

    @Bean
    JwtIssuer jwtIssuer(SigningKeys signingKeys, JwtProperties properties, Clock clock) {
        return new JwtIssuer(signingKeys.current(), properties.accessTokenTtl(), clock);
    }

    @Bean
    JwtVerifier jwtVerifier(SigningKeys signingKeys, Clock clock) {
        return new JwtVerifier(signingKeys, clock);
    }

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
