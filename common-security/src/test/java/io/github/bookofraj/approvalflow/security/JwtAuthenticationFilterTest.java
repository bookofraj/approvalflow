package io.github.bookofraj.approvalflow.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Duration;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

class JwtAuthenticationFilterTest {

    private static final AuthUser MANAGER = new AuthUser(
            3L, "manager@approvalflow.dev", "Manager", null, Set.of("MANAGER"), Set.of("EXPENSE_APPROVE"));

    private final JwtService jwtService = new JwtService("x".repeat(32), Duration.ofMinutes(15), Clock.systemUTC());
    private final JwtAuthenticationFilter filter = new JwtAuthenticationFilter(jwtService);

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void authenticatesValidTokenWithPermissionsAndRoles() throws Exception {
        String token = jwtService.issueAccessToken(MANAGER);

        Authentication authentication = filterWithHeader("Bearer " + token);

        assertThat(authentication.isAuthenticated()).isTrue();
        assertThat(authentication.getPrincipal()).isEqualTo(MANAGER);
        assertThat(authentication.getDetails()).isEqualTo(jwtService.verifyAccessToken(token));
        assertThat(authentication.getAuthorities()).extracting(GrantedAuthority::getAuthority)
                .containsExactlyInAnyOrder("EXPENSE_APPROVE", "ROLE_MANAGER");
    }

    @ParameterizedTest
    @ValueSource(strings = {"Bearer not-a-jwt", "Bearer ", "Basic dXNlcjpwYXNz"})
    void leavesRequestAnonymousWithoutValidToken(String header) throws Exception {
        assertThat(filterWithHeader(header)).isNull();
    }

    @Test
    void leavesRequestAnonymousWithoutHeader() throws Exception {
        assertThat(filterWithHeader(null)).isNull();
    }

    /** Runs the filter and returns the resulting authentication, checking that the chain continued. */
    private Authentication filterWithHeader(String header) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        if (header != null) {
            request.addHeader("Authorization", header);
        }
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).isSameAs(request);
        return SecurityContextHolder.getContext().getAuthentication();
    }
}
