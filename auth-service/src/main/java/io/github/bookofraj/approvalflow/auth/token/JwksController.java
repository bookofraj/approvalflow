package io.github.bookofraj.approvalflow.auth.token;

import io.github.bookofraj.approvalflow.auth.config.SigningKeys;
import io.github.bookofraj.approvalflow.security.RsaKeys;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Publishes the public keys that verify access tokens. The gateway and expense-service fetch them here. */
@RestController
class JwksController {

    private final Map<String, Object> jwks;

    JwksController(SigningKeys signingKeys) {
        this.jwks = RsaKeys.toJwks(signingKeys.publicKeys());
    }

    @GetMapping("/.well-known/jwks.json")
    Map<String, Object> jwks() {
        return jwks;
    }
}
