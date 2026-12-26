package io.github.bookofraj.approvalflow.auth.login;

import io.github.bookofraj.approvalflow.auth.token.TokenResponse;
import io.github.bookofraj.approvalflow.auth.token.TokenService;
import io.github.bookofraj.approvalflow.security.AuthUser;
import io.github.bookofraj.approvalflow.security.VerifiedToken;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.annotation.CurrentSecurityContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
class AuthController {

    private final LoginService loginService;
    private final TokenService tokenService;
    private final LogoutService logoutService;

    AuthController(LoginService loginService, TokenService tokenService, LogoutService logoutService) {
        this.loginService = loginService;
        this.tokenService = tokenService;
        this.logoutService = logoutService;
    }

    @PostMapping("/login")
    TokenResponse login(@Valid @RequestBody LoginRequest request) {
        return loginService.login(request);
    }

    @PostMapping("/refresh")
    TokenResponse refresh(@Valid @RequestBody RefreshRequest request) {
        return tokenService.refresh(request.refreshToken());
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void logout(
            @CurrentSecurityContext(expression = "authentication.details") VerifiedToken accessToken,
            @RequestBody(required = false) LogoutRequest request) {
        logoutService.logout(accessToken, request == null ? null : request.refreshToken());
    }

    @PostMapping("/logout-all")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void logoutAll(@CurrentSecurityContext(expression = "authentication.details") VerifiedToken accessToken) {
        logoutService.logoutAll(accessToken);
    }

    /** Returns the caller as described by their token, without a database query. */
    @GetMapping("/me")
    AuthUser me(@AuthenticationPrincipal AuthUser user) {
        return user;
    }
}
