package com.bigacl.authz.core.resolver;

import com.bigacl.authz.core.model.Subject;
import org.springframework.security.core.Authentication;

/**
 * Resolves a Subject from a Spring Security Authentication.
 * Implementations can customize how the subject is extracted from the authentication.
 */
@FunctionalInterface
public interface SubjectResolver {

    /**
     * Resolves a Subject from the given Authentication.
     *
     * @param authentication The Spring Security Authentication
     * @return The resolved Subject
     * @throws IllegalArgumentException if the authentication cannot be resolved to a subject
     */
    Subject resolve(Authentication authentication);
}
