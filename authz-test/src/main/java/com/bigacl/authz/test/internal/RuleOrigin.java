package com.bigacl.authz.test.internal;

/**
 * Where a rule was declared.
 */
public enum RuleOrigin {

    /** An annotation on the test class, a superclass or an enclosing class. */
    CLASS_ANNOTATION("class"),

    /** An annotation on the test method. */
    METHOD_ANNOTATION("method"),

    /** The fluent API. */
    FLUENT("fluent");

    private final String label;

    RuleOrigin(String label) {
        this.label = label;
    }

    /**
     * Short name used in diagnostics.
     */
    public String label() {
        return label;
    }
}
