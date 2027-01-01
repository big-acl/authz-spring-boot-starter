package com.bigacl.authz.test;

/**
 * How a test reacts when the simulation and the application disagree.
 */
public enum Strictness {

    /**
     * The test fails at its end when a request matched no rule, or when a rule that is not
     * marked lenient was never matched, even if its own assertions pass.
     */
    STRICT,

    /**
     * Unmatched requests and unused rules are not reported. A request that matches no rule
     * is still denied.
     */
    LENIENT
}
