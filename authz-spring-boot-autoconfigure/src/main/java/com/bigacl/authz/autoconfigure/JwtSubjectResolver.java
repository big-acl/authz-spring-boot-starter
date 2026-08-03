package com.bigacl.authz.autoconfigure;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.Map;

/**
 * SubjectResolver that enriches the {@link DefaultSubjectResolver} behaviour with claims
 * from a {@link JwtAuthenticationToken}.
 * <p>
 * This class references OAuth2 resource server types, so it must only be loaded when
 * spring-security-oauth2-resource-server and spring-security-oauth2-jose are on the
 * classpath. {@code AuthzAutoConfiguration} guards it with {@code @ConditionalOnClass}.
 */
public class JwtSubjectResolver extends DefaultSubjectResolver {

    public JwtSubjectResolver(String defaultSubjectType) {
        super(defaultSubjectType);
    }

    @Override
    protected String resolveType(Authentication authentication) {
        // Check for a subject type claim on JWT-based authentication
        if (authentication instanceof JwtAuthenticationToken jwtAuth) {
            String type = jwtAuth.getToken().getClaimAsString("sub_type");
            if (type != null) {
                return type;
            }
        }

        return super.resolveType(authentication);
    }

    @Override
    protected String resolveId(Authentication authentication) {
        // For JWT authentication, prefer 'sub' claim
        if (authentication instanceof JwtAuthenticationToken jwtAuth) {
            return jwtAuth.getToken().getSubject();
        }

        return super.resolveId(authentication);
    }

    @Override
    protected Map<String, Object> resolveProperties(Authentication authentication) {
        Map<String, Object> properties = super.resolveProperties(authentication);

        // For JWT authentication, add relevant claims
        if (authentication instanceof JwtAuthenticationToken jwtAuth) {
            Jwt jwt = jwtAuth.getToken();

            // Add common claims as properties
            addClaimIfPresent(properties, jwt, "email");
            addClaimIfPresent(properties, jwt, "name");
            addClaimIfPresent(properties, jwt, "preferred_username");
            addClaimIfPresent(properties, jwt, "groups");
            addClaimIfPresent(properties, jwt, "tenant_id");
            addClaimIfPresent(properties, jwt, "org_id");
        }

        return properties;
    }

    private void addClaimIfPresent(Map<String, Object> properties, Jwt jwt, String claimName) {
        Object value = jwt.getClaim(claimName);
        if (value != null) {
            properties.put(claimName, value);
        }
    }
}
