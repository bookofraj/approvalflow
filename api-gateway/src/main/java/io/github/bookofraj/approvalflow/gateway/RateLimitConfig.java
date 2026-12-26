package io.github.bookofraj.approvalflow.gateway;

import java.net.InetSocketAddress;
import org.springframework.cloud.gateway.filter.ratelimit.KeyResolver;
import org.springframework.cloud.gateway.filter.ratelimit.RedisRateLimiter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import reactor.core.publisher.Mono;

/**
 * Token buckets in Redis, one per route and client. A request takes tokens out, and the bucket refills
 * every second.
 *
 * <p>If Redis is down, {@link RedisRateLimiter} lets every request through.
 */
@Configuration(proxyBeanMethods = false)
class RateLimitConfig {

    /** A burst of 40 requests, then 20 a second. Primary because the gateway needs one default limiter. */
    @Bean
    @Primary
    RedisRateLimiter apiRateLimiter() {
        return new RedisRateLimiter(20, 40, 1);
    }

    /**
     * Slows down password guessing: a burst of 10 requests, then one every 6 seconds. The refill rate is
     * a whole number of tokens per second, so a request costs 6 tokens instead of refilling 1/6 at a time.
     */
    @Bean
    RedisRateLimiter loginRateLimiter() {
        return new RedisRateLimiter(1, 60, 6);
    }

    /**
     * Limits logged-in users by id and everyone else by IP address.
     *
     * <p>The address is that of the connection. {@code X-Forwarded-For} is ignored, because a client could
     * send a different value each time to avoid the limit.
     */
    @Bean
    KeyResolver clientKeyResolver() {
        return exchange -> {
            Long userId = exchange.getAttribute(AccessTokenFilter.USER_ID_ATTRIBUTE);
            if (userId != null) {
                return Mono.just("user:" + userId);
            }
            InetSocketAddress client = exchange.getRequest().getRemoteAddress();
            return Mono.justOrEmpty(client).map(address -> "ip:" + address.getAddress().getHostAddress());
        };
    }
}
