package com.bigacl.authz.test;

import com.bigacl.authz.core.model.Action;
import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;
import com.bigacl.authz.core.model.Resource;
import com.bigacl.authz.core.model.Subject;
import com.bigacl.authz.core.pdp.PolicyEvaluationException;
import com.bigacl.authz.core.pdp.PolicyEvaluationException.ErrorCode;
import com.bigacl.authz.test.RecordedEvaluation.Outcome;
import com.bigacl.authz.test.internal.Answer;
import com.bigacl.authz.test.internal.MockAuthzState;
import com.bigacl.authz.test.internal.RequestCriteria;
import com.bigacl.authz.test.internal.Rule;
import com.bigacl.authz.test.internal.RuleOrigin;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MockPolicyDecisionPointTests {

    private static final AuthzRequest READ_DOC_1 = request("read", "1");

    private final MockAuthzState state = new MockAuthzState();

    private final MockPolicyDecisionPoint pdp = new MockPolicyDecisionPoint(() -> state);

    @Test
    void identifiesItselfAsAMock() {
        assertThat(pdp.getType()).isEqualTo("mock");
        assertThat(pdp.supports("mock")).isTrue();
        assertThat(pdp.isHealthy()).isTrue();
    }

    @Test
    void aPermitRuleReturnsAPermitAndIsRecorded() {
        rule(RequestCriteria.any().action("read"), Answer.permit());

        AuthzResponse response = pdp.evaluate(READ_DOC_1);

        assertThat(response.isPermit()).isTrue();
        assertThat(state.evaluations()).singleElement().satisfies(evaluation -> {
            assertThat(evaluation.sequence()).isEqualTo(1);
            assertThat(evaluation.request()).isSameAs(READ_DOC_1);
            assertThat(evaluation.outcome()).isEqualTo(Outcome.PERMIT);
            assertThat(evaluation.response()).isSameAs(response);
            assertThat(evaluation.error()).isNull();
            assertThat(evaluation.matchedRule()).isEqualTo("action=read → PERMIT");
            assertThat(evaluation.threadName()).isEqualTo(Thread.currentThread().getName());
        });
    }

    @Test
    void aDenyRuleReturnsADeny() {
        rule(RequestCriteria.any(), Answer.deny());

        AuthzResponse response = pdp.evaluate(READ_DOC_1);

        assertThat(response.isDeny()).isTrue();
        assertThat(response.getReason()).isNull();
        assertThat(state.evaluations()).singleElement()
                .extracting(RecordedEvaluation::outcome).isEqualTo(Outcome.DENY);
    }

    @Test
    void aDenyRuleWithAReasonCarriesIt() {
        rule(RequestCriteria.any(), Answer.deny("not the owner"));

        assertThat(pdp.evaluate(READ_DOC_1).getReason()).isEqualTo("not the owner");
    }

    @ParameterizedTest
    @EnumSource(ErrorCode.class)
    void anErrorRuleThrowsAndIsRecorded(ErrorCode code) {
        rule(RequestCriteria.any(), Answer.error(code));

        assertThatThrownBy(() -> pdp.evaluate(READ_DOC_1))
                .isInstanceOfSatisfying(PolicyEvaluationException.class, exception -> {
                    assertThat(exception.getErrorCode()).isEqualTo(code);
                    assertThat(exception.getPdpType()).isEqualTo("mock");
                });

        assertThat(state.evaluations()).singleElement().satisfies(evaluation -> {
            assertThat(evaluation.outcome()).isEqualTo(Outcome.ERROR);
            assertThat(evaluation.response()).isNull();
            assertThat(evaluation.error()).isInstanceOf(PolicyEvaluationException.class);
            assertThat(evaluation.matchedRule()).isEqualTo("any request → ERROR " + code);
        });
    }

    @Test
    void aRequestMatchingNoRuleIsDeniedWithAResponseAndRecordedAsUnmatched() {
        rule(RequestCriteria.any().action("write"), Answer.permit());

        AuthzResponse response = pdp.evaluate(READ_DOC_1);

        assertThat(response.isDeny()).isTrue();
        assertThat(response.getReason()).isEqualTo("authz-test: no rule matches this request");
        assertThat(response.<Boolean>getContextValue(MockAuthzState.UNMATCHED_MARKER)).isTrue();
        assertThat(state.evaluations()).singleElement().satisfies(evaluation -> {
            assertThat(evaluation.outcome()).isEqualTo(Outcome.UNMATCHED);
            assertThat(evaluation.response()).isSameAs(response);
            assertThat(evaluation.matchedRule()).isNull();
            assertThat(evaluation.error()).isNull();
        });
    }

    @Test
    void evaluationsAreRecordedInArrivalOrder() {
        rule(RequestCriteria.any(), Answer.permit());
        AuthzRequest second = request("write", "2");

        pdp.evaluate(READ_DOC_1);
        pdp.evaluate(second);

        assertThat(state.evaluations()).extracting(RecordedEvaluation::sequence).containsExactly(1, 2);
        assertThat(state.evaluations()).extracting(RecordedEvaluation::request).containsExactly(READ_DOC_1, second);
    }

    @Test
    void recordingsAreImmutableSnapshots() {
        rule(RequestCriteria.any(), Answer.permit());
        pdp.evaluate(READ_DOC_1);
        List<RecordedEvaluation> snapshot = state.evaluations();

        pdp.evaluate(READ_DOC_1);

        assertThat(snapshot).hasSize(1);
        assertThat(state.evaluations()).hasSize(2);
        assertThatThrownBy(snapshot::clear).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void sequenceMatchesTheRecordingOrderUnderConcurrentEvaluations() throws Exception {
        int threads = 8;
        int evaluationsPerThread = 1_000;
        rule(RequestCriteria.any(), Answer.permit());
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        try {
            for (int t = 0; t < threads; t++) {
                executor.submit(() -> {
                    start.await();
                    for (int i = 0; i < evaluationsPerThread; i++) {
                        pdp.evaluate(READ_DOC_1);
                    }
                    return null;
                });
            }
            start.countDown();
            executor.shutdown();
            assertThat(executor.awaitTermination(30, TimeUnit.SECONDS)).isTrue();
        } finally {
            executor.shutdownNow();
        }

        List<RecordedEvaluation> evaluations = state.evaluations();
        assertThat(evaluations).hasSize(threads * evaluationsPerThread);
        for (int i = 0; i < evaluations.size(); i++) {
            assertThat(evaluations.get(i).sequence()).isEqualTo(i + 1);
        }
    }

    @Test
    void theStateIsResolvedOnEachEvaluation() {
        MockAuthzState[] current = {new MockAuthzState()};
        MockPolicyDecisionPoint switching = new MockPolicyDecisionPoint(() -> current[0]);
        MockAuthzState first = current[0];
        first.addRule(new Rule(RequestCriteria.any(), Answer.permit(), false, RuleOrigin.FLUENT, null));

        assertThat(switching.evaluate(READ_DOC_1).isPermit()).isTrue();
        current[0] = new MockAuthzState();

        assertThat(switching.evaluate(READ_DOC_1).isDeny()).isTrue();
        assertThat(first.evaluations()).hasSize(1);
        assertThat(current[0].evaluations()).hasSize(1);
    }

    private void rule(RequestCriteria criteria, Answer answer) {
        state.addRule(new Rule(criteria, answer, false, RuleOrigin.FLUENT, null));
    }

    private static AuthzRequest request(String action, String resourceId) {
        return new AuthzRequest(new Subject("user", "alice"), new Resource("Document", resourceId), new Action(action));
    }
}
