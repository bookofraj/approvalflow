package io.github.bookofraj.approvalflow.auth.token;

import io.github.bookofraj.approvalflow.auth.config.JwtProperties;
import io.github.bookofraj.approvalflow.auth.config.RefreshTokenProperties;
import io.github.bookofraj.approvalflow.auth.user.Permission;
import io.github.bookofraj.approvalflow.auth.user.Role;
import io.github.bookofraj.approvalflow.auth.user.User;
import io.github.bookofraj.approvalflow.auth.user.UserRepository;
import io.github.bookofraj.approvalflow.security.AuthUser;
import io.github.bookofraj.approvalflow.security.JwtService;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Issues, rotates and revokes tokens.
 *
 * <p>Every method locks the user's row first, so operations on one user's tokens run one at a time.
 * Locking only the presented token isn't enough: revoking a family could then miss a token that a
 * simultaneous refresh is still adding to it.
 */
@Service
public class TokenService {

    private static final Logger log = LoggerFactory.getLogger(TokenService.class);
    private static final int REFRESH_TOKEN_BYTES = 32;

    private final UserRepository users;
    private final RefreshTokenRepository refreshTokens;
    private final JwtService jwtService;
    private final JwtProperties jwtProperties;
    private final RefreshTokenProperties refreshTokenProperties;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    TokenService(
            UserRepository users,
            RefreshTokenRepository refreshTokens,
            JwtService jwtService,
            JwtProperties jwtProperties,
            RefreshTokenProperties refreshTokenProperties,
            Clock clock) {
        this.users = users;
        this.refreshTokens = refreshTokens;
        this.jwtService = jwtService;
        this.jwtProperties = jwtProperties;
        this.refreshTokenProperties = refreshTokenProperties;
        this.clock = clock;
    }

    /**
     * Issues the first tokens of a new family.
     *
     * @return empty if the user is disabled
     */
    @Transactional
    public Optional<TokenResponse> startFamily(Long userId) {
        return lockEnabledUser(userId).map(user -> issueTokens(user, UUID.randomUUID()));
    }

    /**
     * Exchanges a refresh token for new tokens. Each refresh token works once.
     *
     * <p>A revoked token that is presented again may have been stolen, and there is no way to tell the
     * thief from the user. The whole family is revoked, so both have to log in again. That must be
     * committed even though the method throws, hence {@code noRollbackFor}.
     *
     * @throws InvalidRefreshTokenException if the token is unknown, expired or revoked, or the user is disabled
     */
    @Transactional(noRollbackFor = InvalidRefreshTokenException.class)
    public TokenResponse refresh(String rawToken) {
        String hash = hash(rawToken);
        Long userId = refreshTokens.findUserIdByTokenHash(hash).orElseThrow(InvalidRefreshTokenException::new);
        User user = lockEnabledUser(userId).orElseThrow(InvalidRefreshTokenException::new);

        // Loaded only now, because another request may have revoked it while this one waited for the lock.
        RefreshToken token = refreshTokens.findByTokenHash(hash).orElseThrow(InvalidRefreshTokenException::new);
        Instant now = clock.instant();
        if (token.isRevoked()) {
            log.warn("Revoked refresh token reused by user {}, revoking family {}", userId, token.getFamilyId());
            refreshTokens.revokeFamily(token.getFamilyId(), now);
            throw new InvalidRefreshTokenException();
        }
        if (token.isExpiredAt(now)) {
            throw new InvalidRefreshTokenException();
        }
        token.revoke(now);
        return issueTokens(user, token.getFamilyId());
    }

    /**
     * Revokes the family of a refresh token, ending that one session.
     *
     * <p>A token that is unknown or belongs to someone else is ignored. Callers can't end another user's
     * session, and can't find out whether a token exists.
     */
    @Transactional
    public void revokeFamily(Long userId, String rawToken) {
        users.lockById(userId);
        refreshTokens.findByTokenHash(hash(rawToken))
                .filter(token -> token.getUserId().equals(userId))
                .ifPresent(token -> refreshTokens.revokeFamily(token.getFamilyId(), clock.instant()));
    }

    /** Revokes every refresh token of a user, ending all their sessions once their access tokens expire. */
    @Transactional
    public void revokeAll(Long userId) {
        users.lockById(userId);
        refreshTokens.revokeAllForUser(userId, clock.instant());
    }

    private Optional<User> lockEnabledUser(Long userId) {
        return users.lockById(userId)
                .filter(User::isEnabled)
                .flatMap(user -> users.findWithRolesById(userId));
    }

    private TokenResponse issueTokens(User user, UUID familyId) {
        byte[] bytes = new byte[REFRESH_TOKEN_BYTES];
        random.nextBytes(bytes);
        String refreshToken = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);

        Instant now = clock.instant();
        refreshTokens.save(new RefreshToken(
                user.getId(), hash(refreshToken), familyId, now, now.plus(refreshTokenProperties.ttl())));

        return new TokenResponse(
                jwtService.issueAccessToken(toAuthUser(user)),
                refreshToken,
                "Bearer",
                jwtProperties.accessTokenTtl().toSeconds());
    }

    /** Plain SHA-256 is enough: unlike a password, a random 32-byte token can't be guessed. */
    private static String hash(String rawToken) {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(sha256.digest(rawToken.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Every Java platform supports SHA-256", e);
        }
    }

    private static AuthUser toAuthUser(User user) {
        Set<String> roles = user.getRoles().stream().map(Role::getName).collect(Collectors.toSet());
        Set<String> permissions = user.getRoles().stream()
                .flatMap(role -> role.getPermissions().stream())
                .map(Permission::getName)
                .collect(Collectors.toSet());
        Long managerId = user.getManager() == null ? null : user.getManager().getId();
        return new AuthUser(user.getId(), user.getEmail(), user.getName(), managerId, roles, permissions);
    }
}
