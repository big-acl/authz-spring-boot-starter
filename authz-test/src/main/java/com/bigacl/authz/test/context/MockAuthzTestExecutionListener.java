package com.bigacl.authz.test.context;

import com.bigacl.authz.test.MockAuthzAssertionError;
import com.bigacl.authz.test.internal.EndOfTestChecks;
import com.bigacl.authz.test.internal.MockAuthzState;
import com.bigacl.authz.test.internal.MockAuthzStateHolder;
import org.springframework.test.context.TestContext;
import org.springframework.test.context.TestContextAnnotationUtils;
import org.springframework.test.context.support.AbstractTestExecutionListener;

import java.util.Optional;

/**
 * Gives each test of a class that opts in with {@link AutoConfigureMockAuthz} its own
 * rules and recordings, and checks at its end that the simulation and the application
 * agreed.
 */
final class MockAuthzTestExecutionListener extends AbstractTestExecutionListener {

    static final int ORDER = 11_000;

    /**
     * After the listener of Spring Security Test, although the two are independent.
     */
    @Override
    public int getOrder() {
        return ORDER;
    }

    /**
     * Runs before {@code @BeforeEach} methods, so that rules can be declared there.
     */
    @Override
    public void beforeTestMethod(TestContext testContext) {
        // Looked up before the application context is touched: this listener must never
        // load a context for a test that does not use the module
        AutoConfigureMockAuthz annotation = TestContextAnnotationUtils.findMergedAnnotation(
                testContext.getTestClass(), AutoConfigureMockAuthz.class);
        if (annotation == null) {
            return;
        }
        MockAuthzState state = holder(testContext).begin();
        state.setStrictness(annotation.strictness());
    }

    /**
     * Runs after {@code @AfterEach} methods, so that what they trigger is checked too.
     */
    @Override
    public void afterTestMethod(TestContext testContext) {
        if (!TestContextAnnotationUtils.hasAnnotation(testContext.getTestClass(), AutoConfigureMockAuthz.class)
                || !testContext.hasApplicationContext()) {
            return;
        }
        // Ended first: whatever the checks do, no state stays bound to the thread
        MockAuthzState state = holder(testContext).end();
        if (state == null) {
            return;
        }
        Optional<MockAuthzAssertionError> findings = EndOfTestChecks.run(state);
        if (findings.isEmpty()) {
            return;
        }
        Throwable testFailure = testContext.getTestException();
        if (testFailure != null) {
            // The failure of the test itself stays the one reported
            testFailure.addSuppressed(findings.get());
        } else {
            throw findings.get();
        }
    }

    private static MockAuthzStateHolder holder(TestContext testContext) {
        return testContext.getApplicationContext().getBean(MockAuthzStateHolder.class);
    }
}
