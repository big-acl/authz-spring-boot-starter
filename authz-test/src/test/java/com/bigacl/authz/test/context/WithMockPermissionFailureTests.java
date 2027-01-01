package com.bigacl.authz.test.context;

import com.bigacl.authz.test.MockAuthzAssertionError;
import com.bigacl.authz.test.MockOutcome;
import com.bigacl.authz.test.WithMockPermission;
import com.bigacl.authz.test.context.app.FixtureDocumentService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.context.support.WithMockUser;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Where the annotation makes a test fail, or changes its outcome with the configuration of
 * the application. Each nested class is executed by JUnit from the test method.
 */
class WithMockPermissionFailureTests {

    // --- unused rules

    @SpringBootTest
    @AutoConfigureMockAuthz
    static class UnusedMethodLevelRule {

        @Test
        @WithMockPermission(action = "write", resourceType = "Document")
        void neverCalled() {
        }
    }

    @Test
    void aMethodLevelRuleThatIsNeverMatchedFailsTheTestAndNamesTheMethod() {
        assertThat(TestRun.of(UnusedMethodLevelRule.class).singleFailure())
                .isInstanceOf(MockAuthzAssertionError.class)
                .hasMessageStartingWith("""
                        authz-test: 1 rule was never matched.

                          [1] method  action=write, resource=Document → PERMIT  (hits: 0)
                                      @WithMockPermission on WithMockPermissionFailureTests$UnusedMethodLevelRule#neverCalled

                        No authorization request was evaluated during this test.
                        """);
    }

    @SpringBootTest
    @AutoConfigureMockAuthz
    @WithMockPermission(action = "write", resourceType = "Document")
    static class UnusedClassLevelRule {

        @Test
        void neverCalled() {
        }
    }

    @Test
    void aClassLevelRuleThatIsNeverMatchedDoesNotFailTheTest() {
        TestRun.of(UnusedClassLevelRule.class).assertAllPassed(1);
    }

    // --- fail-open application

    @SpringBootTest(properties = "authz.fail-closed=false")
    @AutoConfigureMockAuthz
    @WithMockUser("alice")
    static class FailOpen {

        @Autowired
        FixtureDocumentService documentService;

        @Autowired
        com.bigacl.authz.test.MockAuthz authz;

        @Test
        @WithMockPermission(outcome = MockOutcome.UNAVAILABLE)
        void unavailable() {
            assertThat(documentService.read("42")).isEqualTo("document content");
            authz.verify().failed();
        }

        @Test
        @WithMockPermission(outcome = MockOutcome.TIMEOUT)
        void timeout() {
            assertThat(documentService.read("42")).isEqualTo("document content");
            authz.verify().failed();
        }
    }

    @Test
    void unavailableAndTimeoutGrantAccessWhenTheApplicationFailsOpen() {
        TestRun.of(FailOpen.class).assertAllPassed(2);
    }

    // --- misuse

    @SpringBootTest
    static class WithoutOptIn {

        @Test
        @WithMockPermission(action = "read")
        void onTheMethod() {
        }
    }

    @SpringBootTest
    @WithMockPermission(action = "read")
    static class WithoutOptInOnTheClass {

        @Test
        void onTheClass() {
        }
    }

    @Test
    void theAnnotationWithoutTheOptInFailsTheTest() {
        assertThat(TestRun.of(WithoutOptIn.class).singleFailure())
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("authz-test: @WithMockPermission has no effect unless the test class is annotated with"
                        + " @AutoConfigureMockAuthz. Add it to " + WithoutOptIn.class.getName() + ".");
        assertThat(TestRun.of(WithoutOptInOnTheClass.class).singleFailure())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("@WithMockPermission has no effect");
    }

    @SpringBootTest
    @AutoConfigureMockAuthz
    static class Misuse {

        @Test
        @WithMockPermission(resourceId = "42")
        void resourceIdWithoutType() {
        }

        @Test
        @WithMockPermission(reason = "because")
        void reasonWithoutDeny() {
        }

        @Test
        void fine() {
        }
    }

    @Test
    void anUnusableAnnotationFailsItsTestOnlyAndLeavesNoStateBehind() {
        TestRun run = TestRun.of(Misuse.class);

        assertThat(run.succeeded()).isEqualTo(1);
        assertThat(run.failures()).hasSize(2).allSatisfy(failure -> assertThat(failure)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageStartingWith("authz-test: @WithMockPermission on WithMockPermissionFailureTests$Misuse#"));
    }
}
