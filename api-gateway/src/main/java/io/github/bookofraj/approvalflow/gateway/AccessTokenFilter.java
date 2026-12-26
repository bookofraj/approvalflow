package io.github.bookofraj.approvalflow.gateway;

import io.github.bookofraj.approvalflow.security.InvalidTokenException;
import io.github.bookofraj.approvalflow.security.JwtService;
import io.github.bookofraj.approvalflow.security.TokenBlacklist;
import io.github.bookofraj.approvalflow.security.VerifiedToken;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.cloud.gateway.route.Route;
import org.springframework.cloud.gateway.support.ServerWebExchangeUtils;
import org.springframework.core.Ordered;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Lets a request through only with a valid access token that hasn't been revoked by a logout.
 *
 * <p>Routes marked {@link RouteConfig#PUBLIC} are exempt. If Redis is down nobody can tell whether a
 * token was revoked, so the request is refused with 503 rather than let through.
 */
@Component
class AccessTokenFilter implements GlobalFilter, Ordered {

    /** Holds the id of the authenticated user, for the rate limiter. */
    static final String USER_ID_ATTRIBUTE = AccessTokenFilter.class.getName() + ".userId";

    private static final Logger log = LoggerFactory.getLogger(AccessTokenFilter.class);
    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtService jwtService;
    private final ReactiveStringRedisTemplate redis;

    AccessTokenFilter(JwtService jwtService, ReactiveStringRedisTemplate redis) {
        this.jwtService = jwtService;
        this.redis = redis;
    }

    /** Before the rate limiter, which needs the user id. */
    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE + 1;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        Route route = exchange.getRequiredAttribute(ServerWebExchangeUtils.GATEWAY_ROUTE_ATTR);
        if (Boolean.TRUE.equals(route.getMetadata().get(RouteConfig.PUBLIC))) {
            return chain.filter(exchange);
        }
        String header = exchange.getRequest().getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        if (header == null || !header.startsWith(BEARER_PREFIX)) {
            return unauthorized(exchange);
        }
        VerifiedToken token;
        try {
            token = jwtService.verifyAccessToken(header.substring(BEARER_PREFIX.length()));
        } catch (InvalidTokenException e) {
            log.debug("Rejecting invalid access token", e);
            return unauthorized(exchange);
        }
        return isRevoked(token).flatMap(revoked -> {
            if (revoked) {
                return unauthorized(exchange);
            }
            exchange.getAttributes().put(USER_ID_ATTRIBUTE, token.user().id());
            return chain.filter(exchange);
        });
    }

    private Mono<Boolean> isRevoked(VerifiedToken token) {
        return redis.hasKey(TokenBlacklist.key(token.tokenId()))
                .doOnError(e -> log.error("Could not check the token blacklist", e))
                .onErrorMap(e -> new ResponseStatusException(
                        HttpStatus.SERVICE_UNAVAILABLE, "Access tokens can't be checked right now. Try again later", e));
    }

    private static Mono<Void> unauthorized(ServerWebExchange exchange) {
        exchange.getResponse().getHeaders().set(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        return Mono.error(new ResponseStatusException(HttpStatus.UNAUTHORIZED, "A valid access token is required"));
    }
}
