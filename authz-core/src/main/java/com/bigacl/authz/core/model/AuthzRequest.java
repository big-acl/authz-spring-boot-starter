package com.bigacl.authz.core.model;

import java.util.Objects;

/**
 * Represents an authorization request to be evaluated by a PDP.
 * Aligned with the OpenID AuthZEN specification.
 *
 * @param subject  The subject requesting access
 * @param resource The resource being accessed
 * @param action   The action being performed
 * @param context  Additional context for evaluation
 */
public record AuthzRequest(
        Subject subject,
        Resource resource,
        Action action,
        AuthzContext context
) {
    public AuthzRequest {
        Objects.requireNonNull(subject, "Subject cannot be null");
        Objects.requireNonNull(resource, "Resource cannot be null");
        Objects.requireNonNull(action, "Action cannot be null");
        context = context != null ? context : AuthzContext.empty();
    }

    /**
     * Creates an AuthzRequest without context.
     */
    public AuthzRequest(Subject subject, Resource resource, Action action) {
        this(subject, resource, action, AuthzContext.empty());
    }

    /**
     * Creates a new request with additional context.
     */
    public AuthzRequest withContext(AuthzContext additionalContext) {
        return new AuthzRequest(subject, resource, action, context.merge(additionalContext));
    }

    /**
     * Creates a new request with a context value.
     */
    public AuthzRequest withContextValue(String key, Object value) {
        return new AuthzRequest(subject, resource, action, context.with(key, value));
    }

    /**
     * Builder for AuthzRequest.
     */
    public static Builder builder() {
        return new Builder();
    }

    public static class Builder {
        private Subject subject;
        private Resource resource;
        private Action action;
        private AuthzContext context = AuthzContext.empty();

        public Builder subject(Subject subject) {
            this.subject = subject;
            return this;
        }

        public Builder resource(Resource resource) {
            this.resource = resource;
            return this;
        }

        public Builder action(Action action) {
            this.action = action;
            return this;
        }

        public Builder action(String actionName) {
            this.action = new Action(actionName);
            return this;
        }

        public Builder context(AuthzContext context) {
            this.context = context;
            return this;
        }

        public AuthzRequest build() {
            return new AuthzRequest(subject, resource, action, context);
        }
    }
}
