package com.bigacl.authz.test.internal;

/**
 * Finds where, in the test code, a rule or a verification was declared.
 */
final class DeclarationSite {

    private static final String INTERNAL_PACKAGE = DeclarationSite.class.getPackageName() + ".";

    private static final StackWalker WALKER = StackWalker.getInstance();

    private DeclarationSite() {
    }

    /**
     * The first stack frame outside this package, rendered as
     * {@code SimpleClassName.method(File.java:line)}.
     */
    static String ofCaller() {
        return WALKER.walk(frames -> frames
                .filter(frame -> !frame.getClassName().startsWith(INTERNAL_PACKAGE))
                .findFirst()
                .map(DeclarationSite::render)
                .orElse("unknown location"));
    }

    private static String render(StackWalker.StackFrame frame) {
        String className = frame.getClassName();
        String simpleName = className.substring(className.lastIndexOf('.') + 1);
        return simpleName + "." + frame.getMethodName() + "(" + frame.getFileName() + ":" + frame.getLineNumber() + ")";
    }
}
