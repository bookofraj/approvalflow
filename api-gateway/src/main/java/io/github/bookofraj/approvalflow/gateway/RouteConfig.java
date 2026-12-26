package io.github.bookofraj.approvalflow.gateway;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.cloud.gateway.filter.ratelimit.KeyResolver;
import org.springframework.cloud.gateway.filter.ratelimit.RedisRateLimiter;
import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.GatewayFilterSpec;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;

/** Which service handles which path. The first matching route wins, and every other path is a 404. */
@Configuration(proxyBeanMethods = false)
class RouteConfig {

    /** Route metadata: requests are let through without an access token. */
    static final String PUBLIC = "public";

    private static final String AUTH_SERVICE = "lb://auth-service";
    private static final String EXPENSE_SERVICE = "lb://expense-service";

    @Bean
    RouteLocator routes(
            RouteLocatorBuilder builder,
            KeyResolver clientKeyResolver,
            RedisRateLimiter apiRateLimiter,
            // Without the qualifier, the @Primary limiter would be injected whatever the parameter is called.
            @Qualifier("loginRateLimiter") RedisRateLimiter loginRateLimiter) {
        return builder.routes()
                .route("auth-public", route -> route
                        .method(HttpMethod.POST).and().path("/api/auth/login", "/api/auth/refresh")
                        .filters(filters -> rateLimit(filters, loginRateLimiter, clientKeyResolver))
                        .metadata(PUBLIC, true)
                        .uri(AUTH_SERVICE))
                .route("auth", route -> route
                        .path("/api/auth/**", "/api/admin/**")
                        .filters(filters -> rateLimit(filters, apiRateLimiter, clientKeyResolver))
                        .uri(AUTH_SERVICE))
                .route("expenses", route -> route
                        .path("/api/expenses/**")
                        .filters(filters -> rateLimit(filters, apiRateLimiter, clientKeyResolver))
                        .uri(EXPENSE_SERVICE))
                .build();
    }

    private static GatewayFilterSpec rateLimit(
            GatewayFilterSpec filters, RedisRateLimiter rateLimiter, KeyResolver keyResolver) {
        return filters.requestRateLimiter(config -> config
                .setRateLimiter(rateLimiter)
                .setKeyResolver(keyResolver)
                // Lets ApiExceptionHandler write the 429. By default its body is empty.
                .setThrowOnLimit(true));
    }
}
