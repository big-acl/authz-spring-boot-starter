package com.bigacl.authz.test;

import com.bigacl.authz.core.pdp.PolicyEvaluationException;

/**
 * A rule being declared: criteria, then the answer that registers it.
 * <p>
 * Obtained from {@link MockAuthz#when()}.
 */
public interface StubSpec extends RequestSpec<StubSpec> {

    /**
     * The matching requests are permitted.
     */
    Stubbing thenPermit();

    /**
     * The matching requests are denied.
     */
    Stubbing thenDeny();

    /**
     * The matching requests are denied, with a reason in the response.
     */
    Stubbing thenDeny(String reason);

    /**
     * The PDP fails on the matching requests with a {@link PolicyEvaluationException}
     * carrying the given code. Whether access is then refused or granted depends on the
     * {@code authz.fail-closed} setting of the application.
     */
    Stubbing thenError(PolicyEvaluationException.ErrorCode code);

    /**
     * The PDP cannot be reached. Shortcut for {@code thenError(CONNECTION_ERROR)}.
     */
    Stubbing thenUnavailable();

    /**
     * The PDP times out. Shortcut for {@code thenError(TIMEOUT)}: the failure is immediate,
     * the test does not wait.
     */
    Stubbing thenTimeout();
}
