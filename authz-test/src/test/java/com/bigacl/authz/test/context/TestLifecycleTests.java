package com.bigacl.authz.test.context;

import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.RecordedEvaluation;
import com.bigacl.authz.test.RecordedEvaluation.Outcome;
import com.bigacl.authz.test.context.app.FixtureDocumentService;
import com.bigacl.authz.test.internal.MockAuthzStateHolder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.TestContext;
import org.springframework.test.context.TestContextManager;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * Each test gets its own rules and recordings, from before {@code @BeforeEach} to after
 * {@code @AfterEach}. Each nested class is executed by JUnit from the test method.
 */
class TestLifecycleTests {

    @SpringBootTest
    @AutoConfigureMockAuthz
    @WithMockUser("alice")
    abstract static class Fixture {

        @Autowired
        MockAuthz authz;

        @Autowired
        FixtureDocumentService documentService;

        void permitThenRead() {
            authz.when().action("read").thenPermit();

            assertThat(documentService.read("42")).isEqualTo("document content");
        }

        void readWithoutRule() {
            authz.lenient();

            assertThat(authz.evaluations()).isEmpty();
            assertThatThrownBy(() -> documentService.read("42")).isInstanceOf(AccessDeniedException.class);
            assertThat(authz.evaluations()).singleElement()
                    .extracting(RecordedEvaluation::outcome).isEqualTo(Outcome.UNMATCHED);
        }
    }

    // --- isolation between the tests of a class

    @TestMethodOrder(MethodOrderer.OrderAnnotation.class)
    static class PermitFirst extends Fixture {

        @Test
        @Order(1)
        void withARule() {
            permitThenRead();
        }

        @Test
        @Order(2)
        void withoutRule() {
            readWithoutRule();
        }
    }

    @TestMethodOrder(MethodOrderer.OrderAnnotation.class)
    static class PermitLast extends Fixture {

        @Test
        @Order(1)
        void withoutRule() {
            readWithoutRule();
        }

        @Test
        @Order(2)
        void withARule() {
            permitThenRead();
        }
    }

    @Test
    void aTestDoesNotSeeTheRulesOrTheRequestsOfThePreviousOne() {
        TestRun.of(PermitFirst.class).assertAllPassed(2);
        TestRun.of(PermitLast.class).assertAllPassed(2);
    }

    // --- every check reaches the PDP

    static class RepeatedCall extends Fixture {

        @Test
        void twice() {
            authz.permitAll();

            documentService.read("42");
            documentService.read("42");

            authz.verify().resource("Document", "42").times(2);
        }
    }

    @Test
    void callingTheSameSecuredMethodTwiceIsCountedTwice() {
        TestRun.of(RepeatedCall.class).assertAllPassed(1);
    }

    // --- @BeforeEach and @AfterEach

    static class RulesAndIdentityInBeforeEach extends Fixture {

        @BeforeEach
        void setUp() {
            assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("alice");
            authz.when().subject("alice").action("read").thenPermit();
        }

        @Test
        void usesTheRuleOfSetUp() {
            assertThat(documentService.read("42")).isEqualTo("document content");
        }

        @AfterEach
        void tearDown() {
            authz.verify().subject("alice").once();
        }
    }

    @Test
    void rulesAndIdentityAreAvailableInBeforeEachAndRecordingsInAfterEach() {
        TestRun.of(RulesAndIdentityInBeforeEach.class).assertAllPassed(1);
    }

    static class UnmatchedRequestInAfterEach extends Fixture {

        @Test
        void nothing() {
        }

        @AfterEach
        void tearDown() {
            assertThatThrownBy(() -> documentService.read("42")).isInstanceOf(AccessDeniedException.class);
        }
    }

    @Test
    void whatAfterEachTriggersIsCheckedToo() {
        assertThat(TestRun.of(UnmatchedRequestInAfterEach.class).singleFailure())
                .hasMessageContaining("matched no rule");
    }

    // --- end of test

    static class Passing extends Fixture {

        @Test
        void permitted() {
            permitThenRead();
        }
    }

    static class Failing extends Fixture {

        @Test
        void broken() {
            authz.permitAll();

            throw new IllegalStateException("the test itself fails");
        }
    }

    @Test
    void noStateStaysBoundToTheThreadAfterATestPassedOrFailed() {
        MockAuthzStateHolder holder = new TestContextManager(Passing.class).getTestContext()
                .getApplicationContext().getBean(MockAuthzStateHolder.class);

        TestRun.of(Passing.class).assertAllPassed(1);
        assertThatIllegalStateException().isThrownBy(() -> holder.requireState("when()"));

        assertThat(TestRun.of(Failing.class).failures()).hasSize(1);
        assertThatIllegalStateException().isThrownBy(() -> holder.requireState("when()"));
    }

    // --- tests that do not opt in

    @SpringBootTest
    static class NotOptedIn {

        void test() {
        }
    }

    @Test
    void theListenerDoesNotTouchTheContextOfATestClassThatDoesNotOptIn() throws Exception {
        TestContext testContext = mock(TestContext.class);
        given(testContext.getTestClass()).willReturn((Class) NotOptedIn.class);
        given(testContext.getTestMethod()).willReturn(NotOptedIn.class.getDeclaredMethod("test"));
        MockAuthzTestExecutionListener listener = new MockAuthzTestExecutionListener();

        listener.beforeTestMethod(testContext);
        listener.afterTestMethod(testContext);

        verify(testContext, never()).getApplicationContext();
        verify(testContext, never()).hasApplicationContext();
    }
}
