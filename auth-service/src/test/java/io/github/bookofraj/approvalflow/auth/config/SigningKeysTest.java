package io.github.bookofraj.approvalflow.auth.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.github.bookofraj.approvalflow.security.AuthUser;
import io.github.bookofraj.approvalflow.security.JwtIssuer;
import io.github.bookofraj.approvalflow.security.JwtVerifier;
import io.github.bookofraj.approvalflow.security.RsaKeys;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Set;
import org.junit.jupiter.api.Test;

class SigningKeysTest {

    private static final Duration TTL = Duration.ofMinutes(15);
    private static final KeyPair KEY_PAIR = RsaKeys.generate();

    @Test
    void readsTheKeyPairFromThePrivateKey() {
        SigningKeys keys = new SigningKeys(new JwtProperties(pem("PRIVATE KEY", KEY_PAIR.getPrivate()), "", TTL));

        assertThat(keys.current().getPrivate()).isEqualTo(KEY_PAIR.getPrivate());
        assertThat(keys.current().getPublic()).isEqualTo(KEY_PAIR.getPublic());
        assertThat(keys.publicKeys()).hasSize(1);
    }

    @Test
    void generatesADifferentKeyEachTimeWithoutConfiguration() {
        SigningKeys first = new SigningKeys(new JwtProperties("", "", TTL));
        SigningKeys second = new SigningKeys(new JwtProperties(null, null, TTL));

        assertThat(first.current().getPublic()).isNotEqualTo(second.current().getPublic());
    }

    @Test
    void tokensFromThePreviousKeyStayValidAfterARotation() {
        SigningKeys rotated = new SigningKeys(new JwtProperties(
                pem("PRIVATE KEY", RsaKeys.generate().getPrivate()), pem("PUBLIC KEY", KEY_PAIR.getPublic()), TTL));
        AuthUser alice = new AuthUser(4L, "alice@approvalflow.dev", "Alice", 3L, Set.of(), Set.of());
        String oldToken = new JwtIssuer(KEY_PAIR, TTL, Clock.systemUTC()).issueAccessToken(alice);

        assertThat(rotated.publicKeys()).hasSize(2);
        assertThat(rotated.current().getPublic()).isNotEqualTo(KEY_PAIR.getPublic());
        assertThat(new JwtVerifier(rotated, Clock.systemUTC()).verifyAccessToken(oldToken).user()).isEqualTo(alice);
    }

    @Test
    void refusesShortKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        String shortKey = pem("PRIVATE KEY", generator.generateKeyPair().getPrivate());

        assertThatIllegalArgumentException()
                .isThrownBy(() -> new SigningKeys(new JwtProperties(shortKey, "", TTL)))
                .withMessageContaining("2048");
    }

    private static String pem(String type, Key key) {
        String base64 = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(key.getEncoded());
        return "-----BEGIN " + type + "-----\n" + base64 + "\n-----END " + type + "-----\n";
    }
}
