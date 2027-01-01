package com.bigacl.authz.test.internal;

/**
 * A fluent chain that was started and must be closed by a terminal call.
 * <p>
 * Deliberately not a record: two chains opened on the same line are distinct.
 */
public final class OpenChain {

    private final String kind;
    private final String declarationSite;

    OpenChain(String kind, String declarationSite) {
        this.kind = kind;
        this.declarationSite = declarationSite;
    }

    /**
     * The call that opened the chain, for example {@code when()}.
     */
    public String kind() {
        return kind;
    }

    /**
     * Where the chain was opened, for example {@code DocumentTests.canRead(DocumentTests.java:42)}.
     */
    public String declarationSite() {
        return declarationSite;
    }

    @Override
    public String toString() {
        return kind + " at " + declarationSite;
    }
}
