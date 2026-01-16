package com.bigacl.authz.core.resolver;

import com.bigacl.authz.core.model.AuthzContext;
import jakarta.servlet.http.HttpServletRequest;

/**
 * Provides authorization context from the current request.
 * Implementations can add custom context values for policy evaluation.
 */
@FunctionalInterface
public interface AuthzContextProvider {

    /**
     * Provides the authorization context.
     * May return an empty context if no additional context is needed.
     *
     * @return The authorization context
     */
    AuthzContext provide();

    /**
     * Provides the authorization context from an HTTP request.
     * Default implementation calls provide() ignoring the request.
     *
     * @param request The HTTP request (may be null)
     * @return The authorization context
     */
    default AuthzContext provide(HttpServletRequest request) {
        return provide();
    }
}
