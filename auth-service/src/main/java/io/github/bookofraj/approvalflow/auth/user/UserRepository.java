package io.github.bookofraj.approvalflow.auth.user;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

public interface UserRepository extends JpaRepository<User, Long> {

    /**
     * Loads a user with roles and permissions in a single query.
     *
     * @param email a normalized email, see {@link User#normalizeEmail(String)}
     */
    @EntityGraph(attributePaths = "roles.permissions")
    Optional<User> findWithRolesByEmail(String email);

    @EntityGraph(attributePaths = "roles")
    List<User> findAllByOrderById();

    /**
     * Waits until no other transaction is changing who reports to whom, and keeps others out until
     * the current transaction ends.
     */
    @Query(value = "SELECT 1 FROM pg_advisory_xact_lock(hashtext('users.manager_id'))", nativeQuery = true)
    Integer lockReportingLines();
}
