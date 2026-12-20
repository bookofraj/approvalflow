package io.github.bookofraj.approvalflow.auth.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsStringIgnoringCase;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import io.github.bookofraj.approvalflow.auth.ApiIntegrationTest;
import io.github.bookofraj.approvalflow.auth.user.UserRepository;
import io.github.bookofraj.approvalflow.security.AuthUser;
import io.github.bookofraj.approvalflow.security.JwtService;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

class AdminUserControllerTest extends ApiIntegrationTest {

    @Autowired
    private JwtService jwtService;

    @Autowired
    private UserRepository users;

    private RequestPostProcessor admin;

    @BeforeEach
    void logInAsAdmin() throws Exception {
        admin = as("admin");
    }

    @Test
    void adminCanListUsers() throws Exception {
        mockMvc.perform(get("/api/admin/users").with(admin))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[*].email", hasItems("admin@approvalflow.dev", "alice@approvalflow.dev")))
                .andExpect(content().string(not(containsStringIgnoringCase("password"))));
    }

    @ParameterizedTest
    @ValueSource(strings = {"alice", "manager", "finance"})
    void otherRolesCannotListUsers(String demoUser) throws Exception {
        mockMvc.perform(get("/api/admin/users").with(as(demoUser)))
                .andExpect(status().isForbidden())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.status").value(403));
    }

    @Test
    void listingUsersRequiresAToken() throws Exception {
        mockMvc.perform(get("/api/admin/users")).andExpect(status().isUnauthorized());
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
            GET  | /api/admin/users           | 200 | 403
            GET  | /api/admin/users/1         | 200 | 403
            POST | /api/admin/users           | 403 | 409
            PUT  | /api/admin/users/0/roles   | 403 | 404
            PUT  | /api/admin/users/0/manager | 403 | 404
            PUT  | /api/admin/users/0/enabled | 403 | 404
            """)
    void readingAndManagingNeedSeparatePermissions(String method, String path, int withRead, int withManage)
            throws Exception {
        // Writes that get past authorization fail on a duplicate email or unknown user, so nothing changes.
        performWithPermission("USER_READ", method, path).andExpect(status().is(withRead));
        performWithPermission("USER_MANAGE", method, path).andExpect(status().is(withManage));
    }

    @Test
    void createdUserCanLogIn() throws Exception {
        String email = uniqueEmail();

        String location = create(email, "\"EMPLOYEE\", \"MANAGER\"")
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.email").value(email))
                .andExpect(jsonPath("$.enabled").value(true))
                .andExpect(jsonPath("$.roles", contains("EMPLOYEE", "MANAGER")))
                .andReturn().getResponse().getHeader("Location");

        mockMvc.perform(get(location).with(admin))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(email));
        login(email, DEMO_PASSWORD).andExpect(status().isOk());
    }

    @Test
    void duplicateEmailIsAConflict() throws Exception {
        create("ALICE@approvalflow.dev", "\"EMPLOYEE\"")
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.detail").value("A user with email alice@approvalflow.dev already exists"));
    }

    @Test
    void createRejectsInvalidFields() throws Exception {
        send(HttpMethod.POST, "/api/admin/users", """
                {"email": "not-an-email", "name": "", "password": "short", "roles": []}""")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.email").exists())
                .andExpect(jsonPath("$.errors.name").exists())
                .andExpect(jsonPath("$.errors.password").exists())
                .andExpect(jsonPath("$.errors.roles").exists());
    }

    @Test
    void createRejectsPasswordTooLongForBcrypt() throws Exception {
        // 40 characters, but 80 bytes
        send(HttpMethod.POST, "/api/admin/users", """
                {"email": "%s", "name": "Carol", "password": "%s", "roles": ["EMPLOYEE"]}"""
                .formatted(uniqueEmail(), "é".repeat(40)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void createRejectsUnknownRoleAndManager() throws Exception {
        create(uniqueEmail(), "\"EMPLOYEE\", \"WIZARD\"")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value("Unknown roles: WIZARD"));
        send(HttpMethod.POST, "/api/admin/users", """
                {"email": "%s", "name": "Carol", "password": "Password@123", "roles": ["EMPLOYEE"], "managerId": 0}"""
                .formatted(uniqueEmail()))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value("Manager 0 does not exist"));
    }

    @Test
    void unknownUserIsNotFound() throws Exception {
        mockMvc.perform(get("/api/admin/users/0").with(admin))
                .andExpect(status().isNotFound())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON));
    }

    @Test
    void replacesRoles() throws Exception {
        long id = createUser();

        updateRoles(id, "\"FINANCE\"").andExpect(status().isOk());

        mockMvc.perform(get("/api/admin/users/" + id).with(admin))
                .andExpect(jsonPath("$.roles", contains("FINANCE")));
    }

    @Test
    void adminCannotRemoveTheirOwnAdminRole() throws Exception {
        long adminId = demoUserId("admin");

        updateRoles(adminId, "\"EMPLOYEE\"").andExpect(status().isConflict());
        updateRoles(adminId, "\"ADMIN\"").andExpect(status().isOk());
    }

    @Test
    void disabledUserCannotLogInUntilEnabledAgain() throws Exception {
        String email = uniqueEmail();
        long id = idOf(create(email, "\"EMPLOYEE\""));

        updateEnabled(id, false).andExpect(status().isOk());
        login(email, DEMO_PASSWORD).andExpect(status().isUnauthorized());

        updateEnabled(id, true).andExpect(status().isOk());
        login(email, DEMO_PASSWORD).andExpect(status().isOk());
    }

    @Test
    void adminCannotDisableThemselves() throws Exception {
        updateEnabled(demoUserId("admin"), false).andExpect(status().isConflict());
    }

    @Test
    void setsAndRemovesManager() throws Exception {
        long user = createUser();
        long manager = createUser();

        updateManager(user, manager).andExpect(status().isOk()).andExpect(jsonPath("$.managerId").value(manager));
        updateManager(user, null).andExpect(status().isOk()).andExpect(jsonPath("$.managerId").value(nullValue()));
    }

    @Test
    void managerChangeCannotCreateACycle() throws Exception {
        long top = createUser();
        long middle = createUser();
        long bottom = createUser();
        updateManager(middle, top).andExpect(status().isOk());
        updateManager(bottom, middle).andExpect(status().isOk());

        updateManager(top, top).andExpect(status().isConflict());
        updateManager(top, middle).andExpect(status().isConflict());
        updateManager(top, bottom).andExpect(status().isConflict());
    }

    @RepeatedTest(10)
    void simultaneousManagerChangesCannotCreateACycle() throws Exception {
        long first = createUser();
        long second = createUser();
        CyclicBarrier start = new CyclicBarrier(2);

        try (ExecutorService executor = Executors.newFixedThreadPool(2)) {
            Future<Integer> one = executor.submit(() -> {
                start.await();
                return updateManager(first, second).andReturn().getResponse().getStatus();
            });
            Future<Integer> two = executor.submit(() -> {
                start.await();
                return updateManager(second, first).andReturn().getResponse().getStatus();
            });

            assertThat(List.of(one.get(), two.get())).containsExactlyInAnyOrder(200, 409);
        }
    }

    private ResultActions performWithPermission(String permission, String method, String path) throws Exception {
        AuthUser user = new AuthUser(99L, "test@example.com", "Test", null, Set.of(), Set.of(permission));
        return mockMvc.perform(request(HttpMethod.valueOf(method), path)
                .with(bearer(jwtService.issueAccessToken(user)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email": "alice@approvalflow.dev", "name": "Alice", "password": "Password@123",
                         "roles": ["EMPLOYEE"], "managerId": null, "enabled": true}"""));
    }

    private ResultActions send(HttpMethod method, String path, String json) throws Exception {
        return mockMvc.perform(request(method, path)
                .with(admin)
                .contentType(MediaType.APPLICATION_JSON)
                .content(json));
    }

    private ResultActions create(String email, String quotedRoles) throws Exception {
        return send(HttpMethod.POST, "/api/admin/users", """
                {"email": "%s", "name": "Carol", "password": "%s", "roles": [%s]}"""
                .formatted(email, DEMO_PASSWORD, quotedRoles));
    }

    private ResultActions updateRoles(long id, String quotedRoles) throws Exception {
        return send(HttpMethod.PUT, "/api/admin/users/" + id + "/roles", "{\"roles\": [" + quotedRoles + "]}");
    }

    private ResultActions updateEnabled(long id, boolean enabled) throws Exception {
        return send(HttpMethod.PUT, "/api/admin/users/" + id + "/enabled", "{\"enabled\": " + enabled + "}");
    }

    private ResultActions updateManager(long id, Long managerId) throws Exception {
        return send(HttpMethod.PUT, "/api/admin/users/" + id + "/manager", "{\"managerId\": " + managerId + "}");
    }

    private long createUser() throws Exception {
        return idOf(create(uniqueEmail(), "\"EMPLOYEE\""));
    }

    private static long idOf(ResultActions created) throws Exception {
        Number id = JsonPath.read(created.andReturn().getResponse().getContentAsString(), "$.id");
        return id.longValue();
    }

    private long demoUserId(String demoUser) {
        return users.findWithRolesByEmail(demoUser + "@approvalflow.dev").orElseThrow().getId();
    }

    private static String uniqueEmail() {
        return UUID.randomUUID() + "@example.com";
    }
}
