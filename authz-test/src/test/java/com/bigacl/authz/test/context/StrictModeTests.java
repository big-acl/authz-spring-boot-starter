package com.bigacl.authz.test.context;

import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.MockAuthzAssertionError;
import com.bigacl.authz.test.RecordedEvaluation;
import com.bigacl.authz.test.RecordedEvaluation.Outcome;
import com.bigacl.authz.test.Strictness;
import com.bigacl.authz.test.context.app.FixtureDocumentService;
import com.bigacl.authz.test.nomethodsecurity.NoMethodSecurityApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.test.context.support.WithMockUser;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * What makes a test fail although its own assertions pass. Each nested class is a test
 * class as an application would write it, executed by JUnit from the test method.
 */
class StrictModeTests {

    @SpringBootTest
    @AutoConfigureMockAuthz
    @WithMockUser("alice")
    abstract static class Fixture {

        @Autowired
        MockAuthz authz;

        @Autowired
        FixtureDocumentService documentService;
    }

    // --- unmatched request

    static class UnmatchedRequest extends Fixture {

        @Test
        void denied() {
            assertThatThrownBy(() -> documentService.read("42")).isInstanceOf(AccessDeniedException.class);
        }
    }

    @Test
    void aRequestMatchingNoRuleFailsTheTestEvenWhenItExpectsADenial() {
        assertThat(TestRun.of(UnmatchedRequest.class).singleFailure())
                .isInstanceOf(MockAuthzAssertionError.class)
                .hasMessageStartingWith("""
                        authz-test: 1 authorization request matched no rule.

                          #1  subject  = user/alice  {""")
                .hasMessageContaining("""
                              action   = read
                              resource = Document/42
                        """)
                .hasMessageEndingWith("""

                        No rule is active in this test.

                        The request was DENIED. Add a rule for it, e.g.
                          authz.when().action("read").resource("Document", "42").thenPermit();
                        or switch this test to lenient mode with authz.lenient().""");
    }

    @SpringBootTest(properties = "authz.fail-closed=false")
    @AutoConfigureMockAuthz
    @WithMockUser("alice")
    static class UnmatchedRequestWhenFailOpen {

        @Autowired
        FixtureDocumentService documentService;

        @Test
        void denied() {
            assertThatThrownBy(() -> documentService.read("42")).isInstanceOf(AccessDeniedException.class);
        }
    }

    @Test
    void anUnmatchedRequestIsStillDeniedAndStillFailsTheTestWhenTheApplicationFailsOpen() {
        assertThat(TestRun.of(UnmatchedRequestWhenFailOpen.class).singleFailure())
                .isInstanceOf(MockAuthzAssertionError.class)
                .hasMessageContaining("matched no rule");
    }

    // --- unused rule

    static class UnusedRule extends Fixture {

        @Test
        void neverCalled() {
            authz.when().action("write").thenPermit();
        }
    }

    @Test
    void aRuleThatNoRequestMatchesFailsTheTest() {
        assertThat(TestRun.of(UnusedRule.class).singleFailure())
                .isInstanceOf(MockAuthzAssertionError.class)
                .hasMessageStartingWith("""
                        authz-test: 1 rule was never matched.

                          [1] fluent  action=write → PERMIT  (hits: 0)
                                      at StrictModeTests$UnusedRule.neverCalled(StrictModeTests.java:""")
                .hasMessageContaining("No authorization request was evaluated during this test.")
                .hasMessageEndingWith("If the rule is an intentional default, declare it at class level or mark it lenient.");
    }

    static class UnusedLenientRule extends Fixture {

        @Test
        void neverCalled() {
            authz.when().action("write").thenPermit().lenient();
        }
    }

    @Test
    void aLenientRuleMayBeUnused() {
        TestRun.of(UnusedLenientRule.class).assertAllPassed(1);
    }

    @SpringBootTest(classes = NoMethodSecurityApplication.class)
    @AutoConfigureMockAuthz
    @WithMockUser("alice")
    static class MethodSecurityNotEnabled {

        @Autowired
        MockAuthz authz;

        @Autowired
        FixtureDocumentService documentService;

        @Test
        void looksFine() {
            authz.when().action("read").resource("Document", "42").thenPermit();

            assertThat(documentService.read("42")).isEqualTo("document content");
        }
    }

    @Test
    void aRuleIsReportedAsNeverMatchedWhenMethodSecurityIsNotEnabled() {
        assertThat(TestRun.of(MethodSecurityNotEnabled.class).singleFailure())
                .isInstanceOf(MockAuthzAssertionError.class)
                .hasMessageContaining("1 rule was never matched")
                .hasMessageContaining("action=read, resource=Document/42 → PERMIT")
                .hasMessageContaining("method security is not enabled in this test context");
    }

    // --- unfinished chains

    static class UnfinishedWhen extends Fixture {

        @Test
        void forgotten() {
            authz.when().action("read");
        }
    }

    static class UnfinishedVerify extends Fixture {

        @Test
        void forgotten() {
            authz.verify().action("read");
        }
    }

    @Test
    void aWhenChainWithoutTerminalFailsTheTestAndReportsTheLine() {
        assertThat(TestRun.of(UnfinishedWhen.class).singleFailure())
                .isInstanceOf(MockAuthzAssertionError.class)
                .hasMessageMatching("""
                        authz-test: 1 call chain has no terminal call and did nothing\\.

                          when\\(\\) at StrictModeTests\\$UnfinishedWhen\\.forgotten\\(StrictModeTests\\.java:\\d+\\)

                        A when\\(\\) chain must end with .*""");
    }

    @Test
    void aVerifyChainWithoutTerminalFailsTheTestAndReportsTheLine() {
        assertThat(TestRun.of(UnfinishedVerify.class).singleFailure())
                .isInstanceOf(MockAuthzAssertionError.class)
                .hasMessageContaining("verify() at StrictModeTests$UnfinishedVerify.forgotten(StrictModeTests.java:");
    }

    // --- lenient mode

    @SpringBootTest
    @AutoConfigureMockAuthz(strictness = Strictness.LENIENT)
    @WithMockUser("alice")
    static class LenientClass {

        @Autowired
        MockAuthz authz;

        @Autowired
        FixtureDocumentService documentService;

        @Test
        void unmatchedRequest() {
            assertThatThrownBy(() -> documentService.read("42")).isInstanceOf(AccessDeniedException.class);
        }

        @Test
        void unusedRule() {
            authz.when().action("write").thenPermit();
        }
    }

    static class LenientTests extends Fixture {

        @Test
        void unmatchedRequest() {
            authz.lenient();

            assertThatThrownBy(() -> documentService.read("42")).isInstanceOf(AccessDeniedException.class);
        }

        @Test
        void unusedRule() {
            authz.lenient().when().action("write").thenPermit();
        }
    }

    @Test
    void aLenientClassToleratesUnmatchedRequestsAndUnusedRules() {
        TestRun.of(LenientClass.class).assertAllPassed(2);
    }

    @Test
    void aTestCanSwitchItselfToLenientMode() {
        TestRun.of(LenientTests.class).assertAllPassed(2);
    }

    @SpringBootTest
    @AutoConfigureMockAuthz(strictness = Strictness.LENIENT)
    static class LenientClassWithUnfinishedChain {

        @Autowired
        MockAuthz authz;

        @Test
        void forgotten() {
            authz.when().action("read");
        }
    }

    @Test
    void anUnfinishedChainIsReportedEvenInLenientMode() {
        assertThat(TestRun.of(LenientClassWithUnfinishedChain.class).singleFailure())
                .isInstanceOf(MockAuthzAssertionError.class)
                .hasMessageContaining("no terminal call");
    }

    // --- aggregation and interaction with the failure of the test itself

    static class SeveralFindings extends Fixture {

        @Test
        void messy() {
            authz.when().action("write").thenPermit();
            authz.verify().action("read");

            assertThatThrownBy(() -> documentService.read("42")).isInstanceOf(AccessDeniedException.class);
        }
    }

    @Test
    void severalFindingsAreReportedInOneError() {
        assertThat(TestRun.of(SeveralFindings.class).singleFailure())
                .isInstanceOf(MockAuthzAssertionError.class)
                .hasMessageStartingWith("authz-test: 3 checks failed at the end of this test.\n\n1) 1 authorization request matched no rule.")
                .hasMessageContaining("\n\n2) 1 rule was never matched.")
                .hasMessageContaining("\n\n3) 1 call chain has no terminal call");
    }

    static class FailingBody extends Fixture {

        @Test
        void broken() {
            authz.when().action("write").thenPermit();

            throw new IllegalStateException("the test itself fails");
        }
    }

    @Test
    void theFailureOfTheTestItselfIsReportedAndTheFindingsAreSuppressed() {
        Throwable failure = TestRun.of(FailingBody.class).singleFailure();

        assertThat(failure).isInstanceOf(IllegalStateException.class).hasMessage("the test itself fails");
        assertThat(failure.getSuppressed()).singleElement()
                .isInstanceOfSatisfying(MockAuthzAssertionError.class,
                        findings -> assertThat(findings).hasMessageContaining("1 rule was never matched"));
    }

    @Test
    void aPassingTestIsNotAffected() {
        TestRun.of(Passing.class).assertAllPassed(1);
    }

    static class Passing extends Fixture {

        @Test
        void permitted() {
            authz.when().action("read").resource("Document", "42").thenPermit();

            assertThat(documentService.read("42")).isEqualTo("document content");
            assertThat(authz.evaluations()).singleElement()
                    .extracting(RecordedEvaluation::outcome).isEqualTo(Outcome.PERMIT);
        }
    }
}
