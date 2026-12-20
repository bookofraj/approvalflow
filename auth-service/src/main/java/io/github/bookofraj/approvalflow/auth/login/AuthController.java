package io.github.bookofraj.approvalflow.auth.login;

import io.github.bookofraj.approvalflow.security.AuthUser;
import jakarta.validation.Valid;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
class AuthController {

    private final LoginService loginService;

    AuthController(LoginService loginService) {
        this.loginService = loginService;
    }

    @PostMapping("/login")
    LoginResponse login(@Valid @RequestBody LoginRequest request) {
        return loginService.login(request);
    }

    /** Returns the caller as described by their token, without a database query. */
    @GetMapping("/me")
    AuthUser me(@AuthenticationPrincipal AuthUser user) {
        return user;
    }
}
