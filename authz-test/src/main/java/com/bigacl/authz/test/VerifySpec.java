package com.bigacl.authz.test;

/**
 * A verification being written: criteria, then the expected number of matching evaluations.
 * <p>
 * Obtained from {@link MockAuthz#verify()}. The criteria have the same meaning as when
 * declaring a rule. The verification looks at the requests received by the simulated PDP,
 * whichever rule answered them. Every terminal method throws
 * {@link MockAuthzAssertionError} when the expectation is not met.
 */
public interface VerifySpec extends RequestSpec<VerifySpec> {

    /**
     * Exactly one evaluation matches.
     */
    void once();

    /**
     * Exactly {@code expected} evaluations match.
     */
    void times(int expected);

    /**
     * No evaluation matches.
     */
    void never();

    /**
     * At least one evaluation matches.
     */
    void atLeastOnce();

    /**
     * At least one matching evaluation ended in a simulated PDP failure
     * ({@code thenError}, {@code thenUnavailable}, {@code thenTimeout}).
     */
    void failed();
}
