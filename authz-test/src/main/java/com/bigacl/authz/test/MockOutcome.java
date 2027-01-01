package com.bigacl.authz.test;

/**
 * What the simulated PDP answers to the requests matched by a {@link WithMockPermission}.
 */
public enum MockOutcome {

    /** The request is permitted. */
    PERMIT,

    /** The request is denied. */
    DENY,

    /**
     * The PDP cannot be reached. Whether access is then refused or granted depends on the
     * {@code authz.fail-closed} setting of the application.
     */
    UNAVAILABLE,

    /**
     * The PDP times out: the failure is immediate, the test does not wait. Whether access
     * is then refused or granted depends on the {@code authz.fail-closed} setting.
     */
    TIMEOUT
}
