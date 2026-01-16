package com.bigacl.authz.core.model;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * Represents environmental context for authorization evaluation.
 * Contains arbitrary key-value pairs with request environment details.
 *
 * @param values The context values
 */
public record AuthzContext(Map<String, Object> values) {

    public AuthzContext {
        values = values != null ? Collections.unmodifiableMap(new HashMap<>(values)) : Collections.emptyMap();
    }

    /**
     * Creates an empty context.
     */
    public static AuthzContext empty() {
        return new AuthzContext(Collections.emptyMap());
    }

    /**
     * Creates a context from a map.
     */
    public static AuthzContext of(Map<String, Object> values) {
        return new AuthzContext(values);
    }

    /**
     * Creates a context with a single key-value pair.
     */
    public static AuthzContext of(String key, Object value) {
        return new AuthzContext(Map.of(key, value));
    }

    /**
     * Creates a new context with an additional value.
     */
    public AuthzContext with(String key, Object value) {
        Map<String, Object> newValues = new HashMap<>(this.values);
        newValues.put(key, value);
        return new AuthzContext(newValues);
    }

    /**
     * Merges this context with another context.
     */
    public AuthzContext merge(AuthzContext other) {
        if (other == null || other.values.isEmpty()) {
            return this;
        }
        Map<String, Object> merged = new HashMap<>(this.values);
        merged.putAll(other.values);
        return new AuthzContext(merged);
    }

    /**
     * Gets a value from the context.
     */
    @SuppressWarnings("unchecked")
    public <T> T get(String key) {
        return (T) values.get(key);
    }

    /**
     * Gets a value from the context with a default.
     */
    @SuppressWarnings("unchecked")
    public <T> T getOrDefault(String key, T defaultValue) {
        return (T) values.getOrDefault(key, defaultValue);
    }

    /**
     * Checks if the context contains a key.
     */
    public boolean containsKey(String key) {
        return values.containsKey(key);
    }

    /**
     * Checks if the context is empty.
     */
    public boolean isEmpty() {
        return values.isEmpty();
    }

    /**
     * Builder for AuthzContext.
     */
    public static Builder builder() {
        return new Builder();
    }

    public static class Builder {
        private final Map<String, Object> values = new HashMap<>();

        public Builder value(String key, Object value) {
            this.values.put(key, value);
            return this;
        }

        public Builder values(Map<String, Object> values) {
            if (values != null) {
                this.values.putAll(values);
            }
            return this;
        }

        public AuthzContext build() {
            return new AuthzContext(values);
        }
    }
}
