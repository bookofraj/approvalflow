package io.github.bookofraj.approvalflow.auth.login;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import io.github.bookofraj.approvalflow.auth.token.TokenService;
import io.github.bookofraj.approvalflow.auth.user.User;
import io.github.bookofraj.approvalflow.auth.user.UserRepository;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/** Checks the timing protection by counting BCrypt comparisons, which is more reliable than a stopwatch. */
class LoginServiceTest {

    private final UserRepository users = mock();
    private final TokenService tokenService = mock();
    private final PasswordEncoder passwordEncoder = spy(new BCryptPasswordEncoder(4));
    private final LoginService loginService = new LoginService(users, passwordEncoder, tokenService);

    @Test
    void unknownEmailStillRunsOnePasswordComparison() {
        when(users.findByEmail("nobody@example.com")).thenReturn(Optional.empty());

        assertLoginFailsAfterOneComparison("nobody@example.com", "any-password");
        verifyNoInteractions(tokenService);
    }

    @Test
    void wrongPasswordNeverReachesTheTokenService() {
        existingUser();

        assertLoginFailsAfterOneComparison("carol@example.com", "wrong");
        verifyNoInteractions(tokenService);
    }

    @Test
    void disabledUserStillRunsOnePasswordComparison() {
        existingUser();
        when(tokenService.startFamily(any())).thenReturn(Optional.empty());

        assertLoginFailsAfterOneComparison("carol@example.com", "secret");
    }

    private void existingUser() {
        User carol = new User("carol@example.com", "Carol", passwordEncoder.encode("secret"), null, Set.of());
        when(users.findByEmail("carol@example.com")).thenReturn(Optional.of(carol));
    }

    private void assertLoginFailsAfterOneComparison(String email, String password) {
        assertThatExceptionOfType(InvalidCredentialsException.class)
                .isThrownBy(() -> loginService.login(new LoginRequest(email, password)));
        verify(passwordEncoder, times(1)).matches(any(), any());
    }
}
