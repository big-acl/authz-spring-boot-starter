package com.bigacl.authz.test;

/**
 * A registered rule.
 */
public interface Stubbing {

    /**
     * Declares that the rule may legitimately never be matched, so that it is not reported
     * as unused at the end of the test. Use it for rules shared by several tests.
     */
    Stubbing lenient();
}
