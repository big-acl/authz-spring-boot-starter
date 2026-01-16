package com.bigacl.authz.core.model;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Represents the resource being accessed.
 * Aligned with the OpenID AuthZEN specification.
 *
 * @param type       The type/category of the resource (e.g., "document", "account")
 * @param id         The unique identifier of the resource
 * @param properties Additional attributes for policy evaluation
 */
public record Resource(
        String type,
        String id,
        Map<String, Object> properties
) {
    public Resource {
        Objects.requireNonNull(type, "Resource type cannot be null");
        properties = properties != null ? Collections.unmodifiableMap(new HashMap<>(properties)) : Collections.emptyMap();
    }

    /**
     * Creates a Resource with only type and id.
     */
    public Resource(String type, String id) {
        this(type, id, Collections.emptyMap());
    }

    /**
     * Creates a Resource with only type (for search operations).
     */
    public static Resource ofType(String type) {
        return new Resource(type, null, Collections.emptyMap());
    }

    /**
     * Creates a new Resource with an additional property.
     */
    public Resource withProperty(String key, Object value) {
        Map<String, Object> newProps = new HashMap<>(this.properties);
        newProps.put(key, value);
        return new Resource(this.type, this.id, newProps);
    }

    /**
     * Builder for Resource.
     */
    public static Builder builder() {
        return new Builder();
    }

    public static class Builder {
        private String type;
        private String id;
        private final Map<String, Object> properties = new HashMap<>();

        public Builder type(String type) {
            this.type = type;
            return this;
        }

        public Builder id(String id) {
            this.id = id;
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

        public Resource build() {
            return new Resource(type, id, properties);
        }
    }
}
