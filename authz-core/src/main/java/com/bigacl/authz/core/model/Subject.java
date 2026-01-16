package com.bigacl.authz.core.model;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Represents the subject (user or machine principal) requesting access.
 * Aligned with the OpenID AuthZEN specification.
 *
 * @param type       The type/category of the subject (e.g., "user", "service")
 * @param id         The unique identifier of the subject
 * @param properties Additional attributes for policy evaluation
 */
public record Subject(
        String type,
        String id,
        Map<String, Object> properties
) {
    public Subject {
        Objects.requireNonNull(type, "Subject type cannot be null");
        Objects.requireNonNull(id, "Subject id cannot be null");
        properties = properties != null ? Collections.unmodifiableMap(new HashMap<>(properties)) : Collections.emptyMap();
    }

    /**
     * Creates a Subject with only type and id.
     */
    public Subject(String type, String id) {
        this(type, id, Collections.emptyMap());
    }

    /**
     * Creates a new Subject with an additional property.
     */
    public Subject withProperty(String key, Object value) {
        Map<String, Object> newProps = new HashMap<>(this.properties);
        newProps.put(key, value);
        return new Subject(this.type, this.id, newProps);
    }

    /**
     * Builder for Subject.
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

        public Subject build() {
            return new Subject(type, id, properties);
        }
    }
}
