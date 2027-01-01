package com.bigacl.authz.test;

/**
 * Entry point to the simulated Policy Decision Point: declares what it answers during the
 * current test.
 * <p>
 * A rule is opened with {@link #when()}, narrowed with criteria, and closed with the answer:
 * <pre>{@code
 * authz.when().action("read").resource("Document", "123").thenPermit();
 * authz.when().action("delete").resource("Document").thenDeny("documents cannot be deleted");
 * authz.when().resource("Invoice").thenUnavailable();
 * }</pre>
 * Criteria that are not given match everything. When several rules match a request, the
 * most recently declared one answers, so a rule can be overridden later in the test.
 * A request that matches no rule is denied.
 */
public interface MockAuthz {

    /**
     * Opens a rule. The chain must end with one of the {@code then...()} methods of
     * {@link StubSpec}: until then, no rule is registered.
     */
    StubSpec when();

    /**
     * Permits every request. Shortcut for {@code when().thenPermit()}.
     * <p>
     * Meant for tests that are not about authorization. Rules declared afterwards still
     * take precedence.
     */
    Stubbing permitAll();

    /**
     * Denies every request. Shortcut for {@code when().thenDeny()}.
     */
    Stubbing denyAll();
}
