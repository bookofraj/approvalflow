package io.github.bookofraj.approvalflow.security;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.RsaPublicJwk;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Helpers for the RSA keys that sign access tokens. */
public final class RsaKeys {

    private RsaKeys() {
    }

    public static KeyPair generate() {
        return Jwts.SIG.RS256.keyPair().build();
    }

    /** The key's RFC 7638 thumbprint. It depends only on the key, so it never has to be configured. */
    public static String keyId(RSAPublicKey key) {
        return toJwk(key).getId();
    }

    /** The JSON Web Key Set (RFC 7517) that publishes these keys, ready to be written as JSON. */
    public static Map<String, Object> toJwks(Collection<RSAPublicKey> keys) {
        List<Map<String, Object>> jwks = keys.stream()
                .<Map<String, Object>>map(key -> new LinkedHashMap<>(toJwk(key)))
                .toList();
        return Map.of("keys", jwks);
    }

    private static RsaPublicJwk toJwk(RSAPublicKey key) {
        return Jwks.builder().key(key).idFromThumbprint().algorithm("RS256").publicKeyUse("sig").build();
    }
}
