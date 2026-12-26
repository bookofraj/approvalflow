package io.github.bookofraj.approvalflow.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import java.util.stream.Stream;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Authenticates requests that carry a valid {@code Authorization: Bearer} access token.
 *
 * <p>A missing or invalid token leaves the request anonymous. The authorization rules then reject it
 * with 401 on protected endpoints, while public ones such as login keep working.
 *
 * <p>If the token can't be checked because the public keys are unavailable, the response is a 503.
 *
 * <p>The principal is the {@link AuthUser}. The authentication's details hold the {@link VerifiedToken},
 * which logout needs in order to revoke it.
 */
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtVerifier jwtVerifier;
    private final ProblemDetailSecurityHandler problemHandler;

    public JwtAuthenticationFilter(JwtVerifier jwtVerifier, ProblemDetailSecurityHandler problemHandler) {
        this.jwtVerifier = jwtVerifier;
        this.problemHandler = problemHandler;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (header != null && header.startsWith(BEARER_PREFIX)) {
            try {
                authenticate(header.substring(BEARER_PREFIX.length()));
            } catch (KeysUnavailableException e) {
                problemHandler.handleUnverifiable(request, response);
                return;
            }
        }
        chain.doFilter(request, response);
    }

    private void authenticate(String token) {
        try {
            VerifiedToken verifiedToken = jwtVerifier.verifyAccessToken(token);
            AuthUser user = verifiedToken.user();
            UsernamePasswordAuthenticationToken authentication =
                    UsernamePasswordAuthenticationToken.authenticated(user, null, authorities(user));
            authentication.setDetails(verifiedToken);
            SecurityContext context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(authentication);
            SecurityContextHolder.setContext(context);
        } catch (InvalidTokenException e) {
            logger.debug("Ignoring invalid access token", e);
        }
    }

    private static List<GrantedAuthority> authorities(AuthUser user) {
        return Stream.concat(user.permissions().stream(), user.roles().stream().map(role -> "ROLE_" + role))
                .<GrantedAuthority>map(SimpleGrantedAuthority::new)
                .toList();
    }
}
