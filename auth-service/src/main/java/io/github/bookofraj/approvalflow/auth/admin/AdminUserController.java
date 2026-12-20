package io.github.bookofraj.approvalflow.auth.admin;

import io.github.bookofraj.approvalflow.security.AuthUser;
import jakarta.validation.Valid;
import java.net.URI;
import java.util.List;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/users")
class AdminUserController {

    private final UserAdminService userAdminService;

    AdminUserController(UserAdminService userAdminService) {
        this.userAdminService = userAdminService;
    }

    @GetMapping
    @PreAuthorize("hasAuthority('USER_READ')")
    List<UserResponse> findAll() {
        return userAdminService.findAll();
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAuthority('USER_READ')")
    UserResponse findById(@PathVariable Long id) {
        return userAdminService.findById(id);
    }

    @PostMapping
    @PreAuthorize("hasAuthority('USER_MANAGE')")
    ResponseEntity<UserResponse> create(@Valid @RequestBody CreateUserRequest request) {
        UserResponse user = userAdminService.create(request);
        return ResponseEntity.created(URI.create("/api/admin/users/" + user.id())).body(user);
    }

    @PutMapping("/{id}/roles")
    @PreAuthorize("hasAuthority('USER_MANAGE')")
    UserResponse updateRoles(
            @PathVariable Long id,
            @Valid @RequestBody UpdateRolesRequest request,
            @AuthenticationPrincipal AuthUser currentUser) {
        return userAdminService.updateRoles(id, request.roles(), currentUser.id());
    }

    @PutMapping("/{id}/manager")
    @PreAuthorize("hasAuthority('USER_MANAGE')")
    UserResponse updateManager(@PathVariable Long id, @RequestBody UpdateManagerRequest request) {
        return userAdminService.updateManager(id, request.managerId());
    }

    @PutMapping("/{id}/enabled")
    @PreAuthorize("hasAuthority('USER_MANAGE')")
    UserResponse updateEnabled(
            @PathVariable Long id,
            @Valid @RequestBody UpdateEnabledRequest request,
            @AuthenticationPrincipal AuthUser currentUser) {
        return userAdminService.updateEnabled(id, request.enabled(), currentUser.id());
    }
}
