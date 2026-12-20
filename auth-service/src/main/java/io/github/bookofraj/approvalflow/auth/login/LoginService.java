package io.github.bookofraj.approvalflow.auth.login;

import io.github.bookofraj.approvalflow.auth.token.TokenResponse;
import io.github.bookofraj.approvalflow.auth.token.TokenService;
import io.github.bookofraj.approvalflow.auth.user.User;
import io.github.bookofraj.approvalflow.auth.user.UserRepository;
import java.util.Optional;
import java.util.UUID;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class LoginService {

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final TokenService tokenService;
    private final String dummyHash;

    LoginService(UserRepository users, PasswordEncoder passwordEncoder, TokenService tokenService) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.tokenService = tokenService;
        this.dummyHash = passwordEncoder.encode(UUID.randomUUID().toString());
    }

    /**
     * Checks the credentials and issues tokens.
     *
     * <p>Every attempt runs exactly one BCrypt comparison, even for an unknown email. Otherwise unknown
     * emails would be rejected noticeably faster, which would reveal who has an account.
     */
    public TokenResponse login(LoginRequest request) {
        Optional<User> found = users.findByEmail(User.normalizeEmail(request.email()));
        String hash = found.map(User::getPasswordHash).orElse(dummyHash);
        boolean passwordMatches = passwordEncoder.matches(request.password(), hash);

        return found.filter(user -> passwordMatches)
                .flatMap(user -> tokenService.startFamily(user.getId()))
                .orElseThrow(InvalidCredentialsException::new);
    }
}
