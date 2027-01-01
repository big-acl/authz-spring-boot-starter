package com.bigacl.authz.test;

/**
 * Thrown when what the simulated PDP observed differs from what the test expects.
 * <p>
 * An {@link AssertionError}, so that test frameworks report a failed test and not a broken one.
 */
public class MockAuthzAssertionError extends AssertionError {

    private static final long serialVersionUID = 1L;

    public MockAuthzAssertionError(String message) {
        super(message);
    }
}
