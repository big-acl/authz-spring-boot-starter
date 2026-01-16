package com.bigacl.authz.autoconfigure;

import com.bigacl.authz.core.model.Subject;
import com.bigacl.authz.core.resolver.SubjectResolver;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Default implementation of SubjectResolver that extracts subject information
 * from Spring Security Authentication objects.
 */
public class DefaultSubjectResolver implements SubjectResolver {

    private final String defaultSubjectType;

    public DefaultSubjectResolver(String defaultSubjectType) {
        this.defaultSubjectType = defaultSubjectType != null ? defaultSubjectType : "user";
    }

    @Override
    public Subject resolve(Authentication authentication) {
        if (authentication == null) {
            throw new IllegalArgumentException("Authentication cannot be null");
        }

        String type = resolveType(authentication);
        String id = resolveId(authentication);
        Map<String, Object> properties = resolveProperties(authentication);

        return new Subject(type, id, properties);
    }

    /**
     * Resolves the subject type from the authentication.
     */
    protected String resolveType(Authentication authentication) {
        // Check for JWT-based authentication
        if (authentication instanceof JwtAuthenticationToken) {
            Jwt jwt = ((JwtAuthenticationToken) authentication).getToken();
            // Check for subject type claim
            String type = jwt.getClaimAsString("sub_type");
            if (type != null) {
                return type;
            }
        }

        return defaultSubjectType;
    }

    /**
     * Resolves the subject ID from the authentication.
     */
    protected String resolveId(Authentication authentication) {
        // For JWT authentication, prefer 'sub' claim
        if (authentication instanceof JwtAuthenticationToken) {
            Jwt jwt = ((JwtAuthenticationToken) authentication).getToken();
            return jwt.getSubject();
        }

        // Default to principal name
        return authentication.getName();
    }

    /**
     * Resolves additional properties from the authentication.
     */
    protected Map<String, Object> resolveProperties(Authentication authentication) {
        Map<String, Object> properties = new HashMap<>();

        // Add authorities/roles
        List<String> authorities = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        if (!authorities.isEmpty()) {
            properties.put("roles", authorities);
        }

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

        // Add principal details if available
        Object principal = authentication.getPrincipal();
        if (principal != null && !(principal instanceof String)) {
            properties.put("principal_class", principal.getClass().getSimpleName());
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
