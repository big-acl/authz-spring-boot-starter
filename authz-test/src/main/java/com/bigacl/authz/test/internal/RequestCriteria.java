package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.AuthzRequest;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * The conditions an {@link AuthzRequest} must meet to match a rule.
 * <p>
 * Every criterion is optional: one that is not given matches everything, and all the given
 * ones must match. Comparisons are exact and case-sensitive. Instances are immutable; each
 * method returns a narrowed copy.
 */
public final class RequestCriteria {

    private static final RequestCriteria ANY = new RequestCriteria(null, null, null, null, null, false);

    private final String subjectType;
    private final String subjectId;
    private final String action;
    private final String resourceType;
    private final String resourceId;
    private final boolean resourceWithoutId;

    private RequestCriteria(String subjectType, String subjectId, String action,
            String resourceType, String resourceId, boolean resourceWithoutId) {
        this.subjectType = subjectType;
        this.subjectId = subjectId;
        this.action = action;
        this.resourceType = resourceType;
        this.resourceId = resourceId;
        this.resourceWithoutId = resourceWithoutId;
    }

    /**
     * Criteria that match every request.
     */
    public static RequestCriteria any() {
        return ANY;
    }

    /**
     * Matches a subject id, whatever the subject type.
     */
    public RequestCriteria subject(String id) {
        return new RequestCriteria(null, required(id, "subject id"), action,
                resourceType, resourceId, resourceWithoutId);
    }

    /**
     * Matches a subject type and id.
     */
    public RequestCriteria subject(String type, String id) {
        return new RequestCriteria(required(type, "subject type"), required(id, "subject id"), action,
                resourceType, resourceId, resourceWithoutId);
    }

    /**
     * Matches a subject type, whatever the subject id.
     */
    public RequestCriteria subjectType(String type) {
        return new RequestCriteria(required(type, "subject type"), subjectId, action,
                resourceType, resourceId, resourceWithoutId);
    }

    /**
     * Matches an action name.
     */
    public RequestCriteria action(String name) {
        return new RequestCriteria(subjectType, subjectId, required(name, "action name"),
                resourceType, resourceId, resourceWithoutId);
    }

    /**
     * Matches a resource type, whatever the resource id, including none.
     */
    public RequestCriteria resource(String type) {
        return new RequestCriteria(subjectType, subjectId, action,
                required(type, "resource type"), null, false);
    }

    /**
     * Matches a resource type and id.
     */
    public RequestCriteria resource(String type, String id) {
        if (id == null) {
            throw new IllegalArgumentException("resource id must not be null: use resource(type) to match any id"
                    + " or resourceWithoutId(type) to match a resource that has none");
        }
        return new RequestCriteria(subjectType, subjectId, action,
                required(type, "resource type"), id, false);
    }

    /**
     * Matches a resource type when the request carries no resource id.
     */
    public RequestCriteria resourceWithoutId(String type) {
        return new RequestCriteria(subjectType, subjectId, action,
                required(type, "resource type"), null, true);
    }

    /**
     * Matches a resource id, whatever the resource type.
     */
    public RequestCriteria resourceId(String id) {
        return new RequestCriteria(subjectType, subjectId, action,
                resourceType, required(id, "resource id"), false);
    }

    /**
     * Whether the request meets every given criterion.
     */
    public boolean matches(AuthzRequest request) {
        return failedCriteria(request).isEmpty();
    }

    /**
     * The criteria the request does not meet, in a readable form: empty when it matches.
     * Used to explain why the closest rule did not apply.
     */
    public List<String> failedCriteria(AuthzRequest request) {
        List<String> failed = new ArrayList<>();
        check(failed, "subject type", subjectType, request.subject().type());
        check(failed, "subject id", subjectId, request.subject().id());
        check(failed, "action", action, request.action().name());
        check(failed, "resource type", resourceType, request.resource().type());
        check(failed, "resource id", resourceId, request.resource().id());
        if (resourceWithoutId && request.resource().id() != null) {
            failed.add("resource id (expected none, was \"" + request.resource().id() + "\")");
        }
        return failed;
    }

    /**
     * The number of criteria given. Zero for criteria that match every request.
     */
    public int size() {
        int size = 0;
        for (Object criterion : new Object[] {subjectType, subjectId, action, resourceType, resourceId}) {
            if (criterion != null) {
                size++;
            }
        }
        return resourceWithoutId ? size + 1 : size;
    }

    /**
     * A readable form of the criteria, for example
     * {@code subject=user/alice, action=read, resource=Document/123}.
     */
    public String describe() {
        List<String> parts = new ArrayList<>();
        if (subjectType != null || subjectId != null) {
            parts.add("subject=" + pair(subjectType, subjectId));
        }
        if (action != null) {
            parts.add("action=" + action);
        }
        if (resourceWithoutId) {
            parts.add("resource=" + resourceType + " (no id)");
        } else if (resourceType != null || resourceId != null) {
            parts.add("resource=" + pair(resourceType, resourceId));
        }
        return parts.isEmpty() ? "any request" : String.join(", ", parts);
    }

    @Override
    public String toString() {
        return describe();
    }

    private static void check(List<String> failed, String name, String expected, String actual) {
        if (expected != null && !expected.equals(actual)) {
            failed.add(name + " (expected \"" + expected + "\", was "
                    + (actual != null ? "\"" + actual + "\"" : "none") + ")");
        }
    }

    private static String pair(String type, String id) {
        if (type == null) {
            return "*/" + id;
        }
        return id != null ? type + "/" + id : type;
    }

    private static String required(String value, String name) {
        return Objects.requireNonNull(value, () -> name + " must not be null");
    }
}
