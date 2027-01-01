package com.bigacl.authz.test.context;

import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.testkit.engine.EngineTestKit;
import org.junit.platform.testkit.engine.Events;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.platform.engine.discovery.DiscoverySelectors.selectClass;

/**
 * The outcome of a test class executed by JUnit inside a test, to observe how the module
 * makes tests pass or fail.
 */
record TestRun(long succeeded, List<Throwable> failures) {

    static TestRun of(Class<?> testClass) {
        Events tests = EngineTestKit.engine("junit-jupiter").selectors(selectClass(testClass)).execute().testEvents();
        List<Throwable> failures = tests.failed().stream()
                .map(event -> event.getRequiredPayload(TestExecutionResult.class).getThrowable().orElseThrow())
                .toList();
        return new TestRun(tests.succeeded().count(), failures);
    }

    void assertAllPassed(int expectedTests) {
        assertThat(failures).isEmpty();
        assertThat(succeeded).isEqualTo(expectedTests);
    }

    Throwable singleFailure() {
        assertThat(failures).hasSize(1);
        return failures.get(0);
    }
}
