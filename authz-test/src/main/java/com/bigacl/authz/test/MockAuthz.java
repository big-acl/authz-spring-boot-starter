package com.bigacl.authz.test;

import com.bigacl.authz.core.model.AuthzRequest;

import java.util.List;

/**
 * Entry point to the simulated Policy Decision Point: declares what it answers during the
 * current test, and gives access to the requests it received.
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
 * <p>
 * What the application asked can then be verified, or inspected with any assertion library:
 * <pre>{@code
 * authz.verify().subject("user", "alice").action("read").resource("Document", "123").once();
 * authz.verifyNoMoreInteractions();
 *
 * assertThat(authz.requests()).singleElement()
 *         .satisfies(request -> assertThat(request.resource().properties()).containsEntry("owner_id", "alice"));
 * }</pre>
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

    /**
     * Switches the current test to {@link Strictness#LENIENT}: requests that match no rule
     * and rules that are never matched no longer fail it. Such requests are still denied.
     *
     * @return this object, for chaining
     */
    MockAuthz lenient();

    /**
     * The requests received during the current test, in arrival order, as built by the PEP.
     * Immutable snapshot: it does not change when further requests arrive.
     * <p>
     * A decision served by the application's decision cache never reaches the PDP and is
     * therefore not listed.
     */
    List<AuthzRequest> requests();

    /**
     * Same as {@link #requests()}, with what became of each request.
     */
    List<RecordedEvaluation> evaluations();

    /**
     * Opens a verification. The chain must end with one of the counting methods of
     * {@link VerifySpec}: until then, nothing is verified.
     */
    VerifySpec verify();

    /**
     * Verifies that the PDP received no request at all during the current test.
     *
     * @throws MockAuthzAssertionError if at least one request was received
     */
    void verifyNoInteractions();

    /**
     * Verifies that every request received was covered by an earlier successful
     * {@link #verify()}.
     *
     * @throws MockAuthzAssertionError if a request was not verified
     */
    void verifyNoMoreInteractions();
}
