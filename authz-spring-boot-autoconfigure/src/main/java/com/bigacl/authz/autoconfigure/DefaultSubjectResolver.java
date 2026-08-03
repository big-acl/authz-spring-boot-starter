package com.bigacl.authz.autoconfigure;

import com.bigacl.authz.core.model.Subject;
import com.bigacl.authz.core.resolver.SubjectResolver;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Default implementation of SubjectResolver that extracts subject information
 * from Spring Security Authentication objects.
 * <p>
 * Only depends on spring-security-core. JWT claim extraction lives in
 * {@link JwtSubjectResolver}, which is used instead of this class when the OAuth2
 * resource server classes are on the classpath.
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
     *
     * @param authentication The Spring Security Authentication
     * @return The subject type
     */
    protected String resolveType(Authentication authentication) {
        return defaultSubjectType;
    }

    /**
     * Resolves the subject ID from the authentication.
     *
     * @param authentication The Spring Security Authentication
     * @return The subject ID
     */
    protected String resolveId(Authentication authentication) {
        return authentication.getName();
    }

    /**
     * Resolves additional properties from the authentication.
     *
     * @param authentication The Spring Security Authentication
     * @return A mutable map of subject properties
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

        // Add principal details if available
        Object principal = authentication.getPrincipal();
        if (principal != null && !(principal instanceof String)) {
            properties.put("principal_class", principal.getClass().getSimpleName());
        }

        return properties;
    }
}
