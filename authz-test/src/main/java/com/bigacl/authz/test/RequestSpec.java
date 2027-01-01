package com.bigacl.authz.test;

/**
 * Criteria on an authorization request.
 * <p>
 * Every method narrows the match and none is required: a criterion that is not given
 * matches everything. Values are compared exactly and are case-sensitive. Calling a subject
 * or resource method again replaces the previous subject or resource criterion.
 *
 * @param <SELF> the type returned by each method, for chaining
 */
public interface RequestSpec<SELF extends RequestSpec<SELF>> {

    /**
     * Matches a subject id, whatever the subject type.
     */
    SELF subject(String id);

    /**
     * Matches a subject type and id.
     */
    SELF subject(String type, String id);

    /**
     * Matches an action name, that is the permission given to {@code hasPermission()}.
     */
    SELF action(String name);

    /**
     * Matches a resource type, whatever the resource id, including none.
     */
    SELF resource(String type);

    /**
     * Matches a resource type and id.
     */
    SELF resource(String type, String id);

    /**
     * Matches a resource type when the request carries no resource id, as with
     * {@code hasPermission(null, 'Document', 'create')}.
     */
    SELF resourceWithoutId(String type);
}
