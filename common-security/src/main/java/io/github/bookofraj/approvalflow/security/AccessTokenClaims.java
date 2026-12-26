package io.github.bookofraj.approvalflow.security;

/** What {@link JwtIssuer} writes into an access token and {@link JwtVerifier} expects to find. */
final class AccessTokenClaims {

    static final String ISSUER = "approvalflow-auth";
    static final String ACCESS_TYPE = "access";

    static final String TYPE = "typ";
    static final String EMAIL = "email";
    static final String NAME = "name";
    static final String MANAGER = "mgr";
    static final String ROLES = "roles";
    static final String PERMISSIONS = "perms";

    private AccessTokenClaims() {
    }
}
