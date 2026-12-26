package io.github.bookofraj.approvalflow.auth.config;

import io.github.bookofraj.approvalflow.security.PublicKeySource;
import io.github.bookofraj.approvalflow.security.RsaKeys;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.converter.RsaKeyConverters;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/** The key pair that signs access tokens, and every public key that may verify them. */
@Component
public class SigningKeys implements PublicKeySource {

    private static final Logger log = LoggerFactory.getLogger(SigningKeys.class);
    private static final int MIN_KEY_BITS = 2048;

    private final KeyPair current;
    private final Map<String, RSAPublicKey> publicKeys = new LinkedHashMap<>();

    SigningKeys(JwtProperties properties) {
        if (StringUtils.hasText(properties.privateKey())) {
            current = toKeyPair(properties.privateKey());
        } else {
            log.warn("JWT_PRIVATE_KEY is not set, so a new key was generated. Access tokens stop working after a "
                    + "restart, and running several instances needs a shared key");
            current = RsaKeys.generate();
        }
        publish((RSAPublicKey) current.getPublic());
        if (StringUtils.hasText(properties.previousPublicKey())) {
            publish(RsaKeyConverters.x509().convert(stream(properties.previousPublicKey())));
        }
    }

    public KeyPair current() {
        return current;
    }

    public Collection<RSAPublicKey> publicKeys() {
        return publicKeys.values();
    }

    @Override
    public Optional<PublicKey> findCached(String keyId) {
        return Optional.ofNullable(publicKeys.get(keyId));
    }

    /** Every key is known from the start, so there is nothing to fetch. */
    @Override
    public CompletableFuture<Optional<PublicKey>> find(String keyId) {
        return CompletableFuture.completedFuture(findCached(keyId));
    }

    private void publish(RSAPublicKey key) {
        if (key.getModulus().bitLength() < MIN_KEY_BITS) {
            throw new IllegalArgumentException("JWT keys must have at least " + MIN_KEY_BITS + " bits");
        }
        publicKeys.put(RsaKeys.keyId(key), key);
    }

    /** An RSA private key in PKCS #8 format also contains the numbers that make up its public key. */
    private static KeyPair toKeyPair(String pem) {
        RSAPrivateKey privateKey = RsaKeyConverters.pkcs8().convert(stream(pem));
        if (!(privateKey instanceof RSAPrivateCrtKey key)) {
            throw new IllegalArgumentException("JWT_PRIVATE_KEY does not contain its public key");
        }
        try {
            PublicKey publicKey = KeyFactory.getInstance("RSA")
                    .generatePublic(new RSAPublicKeySpec(key.getModulus(), key.getPublicExponent()));
            return new KeyPair(publicKey, key);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("JWT_PRIVATE_KEY is not a usable RSA key", e);
        }
    }

    private static InputStream stream(String pem) {
        return new ByteArrayInputStream(pem.strip().getBytes(StandardCharsets.UTF_8));
    }
}
