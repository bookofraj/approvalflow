package io.github.bookofraj.approvalflow.security;

import java.security.PublicKey;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

/** Where {@link JwtVerifier} finds the public key that a token names in its {@code kid} header. */
public interface PublicKeySource {

    /** Returns the key if it is known right now, without waiting for anything. */
    Optional<PublicKey> findCached(String keyId);

    /**
     * Looks the key up, fetching newer keys if needed. Empty if there is no such key.
     *
     * <p>Completes with {@link KeysUnavailableException} if that can't be determined.
     */
    CompletableFuture<Optional<PublicKey>> find(String keyId);
}
