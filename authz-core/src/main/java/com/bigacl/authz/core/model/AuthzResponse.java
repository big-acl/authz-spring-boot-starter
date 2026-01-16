package com.bigacl.authz.core.model;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * Represents the authorization decision from a PDP.
 * Aligned with the OpenID AuthZEN specification.
 *
 * @param decision True if access is permitted, false if denied
 * @param context  Additional metadata about the decision (reasons, obligations, etc.)
 */
public record AuthzResponse(
        boolean decision,
        Map<String, Object> context
) {
    public AuthzResponse {
        context = context != null ? Collections.unmodifiableMap(new HashMap<>(context)) : Collections.emptyMap();
    }

    /**
     * Creates a response with only the decision.
     */
    public AuthzResponse(boolean decision) {
        this(decision, Collections.emptyMap());
    }

    /**
     * Creates a permit response.
     */
    public static AuthzResponse permit() {
        return new AuthzResponse(true);
    }

    /**
     * Creates a permit response with context.
     */
    public static AuthzResponse permit(Map<String, Object> context) {
        return new AuthzResponse(true, context);
    }

    /**
     * Creates a deny response.
     */
    public static AuthzResponse deny() {
        return new AuthzResponse(false);
    }

    /**
     * Creates a deny response with context.
     */
    public static AuthzResponse deny(Map<String, Object> context) {
        return new AuthzResponse(false, context);
    }

    /**
     * Creates a deny response with a reason.
     */
    public static AuthzResponse denyWithReason(String reason) {
        return new AuthzResponse(false, Map.of("reason", reason));
    }

    /**
     * Checks if this is a permit decision.
     */
    public boolean isPermit() {
        return decision;
    }

    /**
     * Checks if this is a deny decision.
     */
    public boolean isDeny() {
        return !decision;
    }

    /**
     * Gets the reason from context if present.
     */
    public String getReason() {
        Object reason = context.get("reason");
        return reason != null ? reason.toString() : null;
    }

    /**
     * Gets a context value.
     */
    @SuppressWarnings("unchecked")
    public <T> T getContextValue(String key) {
        return (T) context.get(key);
    }
}
