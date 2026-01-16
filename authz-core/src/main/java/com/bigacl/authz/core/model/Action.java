package com.bigacl.authz.core.model;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Represents the action/operation being requested.
 * Aligned with the OpenID AuthZEN specification.
 *
 * @param name       The name of the action (e.g., "read", "write", "delete")
 * @param properties Additional action parameters or metadata
 */
public record Action(
        String name,
        Map<String, Object> properties
) {
    public Action {
        Objects.requireNonNull(name, "Action name cannot be null");
        properties = properties != null ? Collections.unmodifiableMap(new HashMap<>(properties)) : Collections.emptyMap();
    }

    /**
     * Creates an Action with only a name.
     */
    public Action(String name) {
        this(name, Collections.emptyMap());
    }

    /**
     * Creates an Action from a permission object (typically from hasPermission).
     */
    public static Action fromPermission(Object permission) {
        if (permission == null) {
            throw new IllegalArgumentException("Permission cannot be null");
        }
        return new Action(permission.toString());
    }

    /**
     * Creates a new Action with an additional property.
     */
    public Action withProperty(String key, Object value) {
        Map<String, Object> newProps = new HashMap<>(this.properties);
        newProps.put(key, value);
        return new Action(this.name, newProps);
    }

    /**
     * Builder for Action.
     */
    public static Builder builder() {
        return new Builder();
    }

    public static class Builder {
        private String name;
        private final Map<String, Object> properties = new HashMap<>();

        public Builder name(String name) {
            this.name = name;
            return this;
        }

        public Builder property(String key, Object value) {
            this.properties.put(key, value);
            return this;
        }

        public Builder properties(Map<String, Object> properties) {
            if (properties != null) {
                this.properties.putAll(properties);
            }
            return this;
        }

        public Action build() {
            return new Action(name, properties);
        }
    }
}
