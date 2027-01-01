package com.bigacl.authz.test;

import com.bigacl.authz.core.model.Action;
import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.Resource;
import com.bigacl.authz.core.model.Subject;
import com.bigacl.authz.core.pdp.PolicyEvaluationException;
import com.bigacl.authz.test.RecordedEvaluation.Outcome;
import com.bigacl.authz.test.internal.DefaultMockAuthz;
import com.bigacl.authz.test.internal.MockAuthzState;
import com.bigacl.authz.test.internal.MockAuthzStateHolder;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class VerificationTests {

    private final MockAuthzStateHolder holder = new MockAuthzStateHolder();

    private final MockAuthzState state = holder.begin();

    private final MockAuthz authz = new DefaultMockAuthz(holder);

    private final MockPolicyDecisionPoint pdp = new MockPolicyDecisionPoint(holder);

    // --- requests() and evaluations()

    @Test
    void requestsAndEvaluationsAreListedInArrivalOrder() {
        authz.permitAll();
        AuthzRequest first = evaluate("alice", "read", "Document", "1");
        AuthzRequest second = evaluate("bob", "write", "Document", "2");

        assertThat(authz.requests()).containsExactly(first, second);
        assertThat(authz.evaluations()).extracting(RecordedEvaluation::sequence).containsExactly(1, 2);
        assertThat(authz.evaluations()).extracting(RecordedEvaluation::outcome)
                .containsExactly(Outcome.PERMIT, Outcome.PERMIT);
    }

    @Test
    void requestsAndEvaluationsAreImmutableSnapshots() {
        authz.permitAll();
        evaluate("alice", "read", "Document", "1");
        List<AuthzRequest> requests = authz.requests();
        List<RecordedEvaluation> evaluations = authz.evaluations();

        evaluate("alice", "read", "Document", "2");

        assertThat(requests).hasSize(1);
        assertThat(evaluations).hasSize(1);
        assertThatThrownBy(requests::clear).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(evaluations::clear).isInstanceOf(UnsupportedOperationException.class);
    }

    // --- terminals

    @Test
    void oncePassesForExactlyOneMatch() {
        authz.permitAll();
        evaluate("alice", "read", "Document", "1");
        evaluate("alice", "write", "Document", "1");

        assertThatCode(() -> authz.verify().action("read").once()).doesNotThrowAnyException();
    }

    @Test
    void onceFailsForNoMatchAndForSeveral() {
        authz.permitAll();
        evaluate("alice", "read", "Document", "1");
        evaluate("alice", "read", "Document", "2");

        assertThatThrownBy(() -> authz.verify().action("delete").once()).isInstanceOf(MockAuthzAssertionError.class);
        assertThatThrownBy(() -> authz.verify().action("read").once()).isInstanceOf(MockAuthzAssertionError.class);
    }

    @Test
    void timesPassesForTheExactCountOnly() {
        authz.permitAll();
        evaluate("alice", "read", "Document", "1");
        evaluate("alice", "read", "Document", "2");

        assertThatCode(() -> authz.verify().action("read").times(2)).doesNotThrowAnyException();
        assertThatThrownBy(() -> authz.verify().action("read").times(3)).isInstanceOf(MockAuthzAssertionError.class);
        assertThatIllegalArgumentException().isThrownBy(() -> authz.verify().times(-1));
    }

    @Test
    void neverPassesWhenNothingMatches() {
        authz.permitAll();
        evaluate("alice", "read", "Document", "1");

        assertThatCode(() -> authz.verify().action("delete").never()).doesNotThrowAnyException();
        assertThatThrownBy(() -> authz.verify().action("read").never()).isInstanceOf(MockAuthzAssertionError.class);
    }

    @Test
    void atLeastOncePassesForOneOrMoreMatches() {
        authz.permitAll();
        evaluate("alice", "read", "Document", "1");
        evaluate("alice", "read", "Document", "2");

        assertThatCode(() -> authz.verify().action("read").atLeastOnce()).doesNotThrowAnyException();
        assertThatThrownBy(() -> authz.verify().action("delete").atLeastOnce())
                .isInstanceOf(MockAuthzAssertionError.class);
    }

    @Test
    void failedPassesOnlyForAnEvaluationThatEndedInASimulatedError() {
        authz.when().action("read").thenPermit();
        authz.when().action("write").thenDeny();
        authz.when().action("delete").thenUnavailable();
        evaluate("alice", "read", "Document", "1");
        evaluate("alice", "write", "Document", "1");
        evaluate("alice", "delete", "Document", "1");

        assertThatCode(() -> authz.verify().action("delete").failed()).doesNotThrowAnyException();
        assertThatCode(() -> authz.verify().failed()).doesNotThrowAnyException();
        assertThatThrownBy(() -> authz.verify().action("read").failed()).isInstanceOf(MockAuthzAssertionError.class);
        assertThatThrownBy(() -> authz.verify().action("write").failed()).isInstanceOf(MockAuthzAssertionError.class);
    }

    @Test
    void criteriaHaveTheSameMeaningAsWhenDeclaringARule() {
        authz.permitAll();
        evaluate("alice", "read", "Document", "1");
        evaluate("alice", "create", "Document", null);

        authz.verify().subject("alice").times(2);
        authz.verify().subject("user", "alice").times(2);
        authz.verify().subject("service", "alice").never();
        authz.verify().resource("Document").times(2);
        authz.verify().resource("Document", "1").once();
        authz.verify().resourceWithoutId("Document").once();
        authz.verify().subject("alice").action("read").resource("Document", "1").once();
    }

    @Test
    void verificationDoesNotDependOnTheRuleThatAnswered() {
        evaluate("alice", "read", "Document", "1");

        assertThat(authz.evaluations()).singleElement()
                .extracting(RecordedEvaluation::outcome).isEqualTo(Outcome.UNMATCHED);
        assertThatCode(() -> authz.verify().action("read").once()).doesNotThrowAnyException();
    }

    // --- verifyNoInteractions / verifyNoMoreInteractions

    @Test
    void verifyNoInteractionsPassesWhenNothingWasEvaluated() {
        authz.permitAll();

        assertThatCode(authz::verifyNoInteractions).doesNotThrowAnyException();
    }

    @Test
    void verifyNoInteractionsFailsOtherwise() {
        authz.permitAll();
        evaluate("alice", "read", "Document", "1");

        assertThatThrownBy(authz::verifyNoInteractions)
                .isInstanceOf(MockAuthzAssertionError.class)
                .hasMessage("""
                        authz-test: expected no authorization request, but the PDP received 1.

                        Recorded 1 evaluation:
                          #1  subject=user/alice, action=read, resource=Document/1 → PERMIT""");
    }

    @Test
    void verifyNoMoreInteractionsPassesOnlyWhenEveryEvaluationWasVerified() {
        authz.permitAll();
        evaluate("alice", "read", "Document", "1");
        evaluate("alice", "write", "Document", "1");

        authz.verify().action("read").once();
        assertThatThrownBy(authz::verifyNoMoreInteractions)
                .isInstanceOf(MockAuthzAssertionError.class)
                .hasMessage("""
                        authz-test: 1 evaluation was not verified.

                        Not verified:
                          #2  subject=user/alice, action=write, resource=Document/1 → PERMIT

                        Recorded 2 evaluations:
                          #1  subject=user/alice, action=read, resource=Document/1 → PERMIT
                          #2  subject=user/alice, action=write, resource=Document/1 → PERMIT""");

        authz.verify().action("write").once();
        assertThatCode(authz::verifyNoMoreInteractions).doesNotThrowAnyException();
    }

    @Test
    void aFailedVerificationCoversNothing() {
        authz.permitAll();
        evaluate("alice", "read", "Document", "1");

        assertThatThrownBy(() -> authz.verify().action("read").times(2)).isInstanceOf(MockAuthzAssertionError.class);

        assertThatThrownBy(authz::verifyNoMoreInteractions).isInstanceOf(MockAuthzAssertionError.class);
    }

    @Test
    void failedCoversOnlyTheEvaluationsInError() {
        authz.when().action("read").thenTimeout();
        authz.when().resource("Document", "2").thenPermit();
        evaluate("alice", "read", "Document", "1");
        evaluate("alice", "read", "Document", "2");

        authz.verify().action("read").failed();

        assertThatThrownBy(authz::verifyNoMoreInteractions)
                .hasMessageContaining("Not verified:\n  #2 ");
    }

    @Test
    void verifyNoMoreInteractionsPassesWhenNothingWasEvaluated() {
        assertThatCode(authz::verifyNoMoreInteractions).doesNotThrowAnyException();
    }

    // --- failure messages

    @Test
    void aFailureMessageStatesTheCriteriaBothCountsAndEveryEvaluation() {
        authz.when().action("read").thenPermit();
        authz.when().action("write").thenDeny();
        authz.when().action("delete").thenTimeout();
        evaluate("alice", "read", "Document", "1");
        evaluate("bob", "write", "Document", "2");
        evaluate("alice", "delete", "Document", "3");
        evaluate("alice", "create", "Invoice", null);

        assertThatThrownBy(() -> authz.verify().subject("user", "alice").action("read").resource("Document", "9").once())
                .isInstanceOf(MockAuthzAssertionError.class)
                .hasMessage("""
                        authz-test: verification failed.

                          Expected: exactly 1 evaluation matching: subject=user/alice, action=read, resource=Document/9
                          Actual:   0

                        Recorded 4 evaluations:
                          #1  subject=user/alice, action=read, resource=Document/1 → PERMIT
                          #2  subject=user/bob, action=write, resource=Document/2 → DENY
                          #3  subject=user/alice, action=delete, resource=Document/3 → ERROR TIMEOUT
                          #4  subject=user/alice, action=create, resource=Invoice (no id) → DENY (no matching rule)""");
    }

    @Test
    void eachTerminalWordsItsExpectation() {
        authz.permitAll();
        evaluate("alice", "read", "Document", "1");

        assertThatThrownBy(() -> authz.verify().times(3))
                .hasMessageContaining("Expected: exactly 3 evaluations matching: any request\n  Actual:   1");
        assertThatThrownBy(() -> authz.verify().never())
                .hasMessageContaining("Expected: no evaluation matching: any request\n  Actual:   1");
        assertThatThrownBy(() -> authz.verify().action("x").atLeastOnce())
                .hasMessageContaining("Expected: at least 1 evaluation matching: action=x\n  Actual:   0");
        assertThatThrownBy(() -> authz.verify().failed())
                .hasMessageContaining("Expected: at least 1 evaluation that ended in a simulated PDP error, matching: any request\n  Actual:   0");
    }

    @Test
    void aFailureWithNoEvaluationSaysSo() {
        assertThatThrownBy(() -> authz.verify().once())
                .hasMessageEndingWith("No evaluation was recorded during this test.");
    }

    // --- unfinished chains

    @Test
    void aVerifyChainWithoutTerminalIsListedAsUnfinished() {
        int line = currentLine(); authz.verify().action("read");

        assertThat(state.unfinishedChains()).singleElement().satisfies(chain -> {
            assertThat(chain.kind()).isEqualTo("verify()");
            assertThat(chain.declarationSite()).isEqualTo(
                    "VerificationTests.aVerifyChainWithoutTerminalIsListedAsUnfinished(VerificationTests.java:" + line + ")");
        });
    }

    @Test
    void aVerifyChainIsClosedByItsTerminalWhetherItPassesOrFails() {
        authz.verify().never();
        assertThatThrownBy(() -> authz.verify().once()).isInstanceOf(MockAuthzAssertionError.class);

        assertThat(state.unfinishedChains()).isEmpty();
    }

    // --- helpers

    private AuthzRequest evaluate(String subjectId, String action, String resourceType, String resourceId) {
        AuthzRequest request = new AuthzRequest(new Subject("user", subjectId),
                new Resource(resourceType, resourceId), new Action(action));
        try {
            pdp.evaluate(request);
        } catch (PolicyEvaluationException expected) {
            // recorded as ERROR
        }
        return request;
    }

    private static int currentLine() {
        return StackWalker.getInstance().walk(frames -> frames.skip(1).findFirst().orElseThrow().getLineNumber());
    }
}
