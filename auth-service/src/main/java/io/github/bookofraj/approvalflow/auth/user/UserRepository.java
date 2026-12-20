package io.github.bookofraj.approvalflow.auth.user;

import jakarta.persistence.LockModeType;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

public interface UserRepository extends JpaRepository<User, Long> {

    /** @param email a normalized email, see {@link User#normalizeEmail(String)} */
    Optional<User> findByEmail(String email);

    /** Loads a user with roles and permissions in a single query. */
    @EntityGraph(attributePaths = "roles.permissions")
    Optional<User> findWithRolesById(Long id);

    /** Loads a user and makes other transactions that lock the same user wait for this one to end. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.id = :id")
    Optional<User> lockById(Long id);

    @EntityGraph(attributePaths = "roles")
    List<User> findAllByOrderById();

    /**
     * Waits until no other transaction is changing who reports to whom, and keeps others out until
     * the current transaction ends.
     */
    @Query(value = "SELECT 1 FROM pg_advisory_xact_lock(hashtext('users.manager_id'))", nativeQuery = true)
    Integer lockReportingLines();
}
