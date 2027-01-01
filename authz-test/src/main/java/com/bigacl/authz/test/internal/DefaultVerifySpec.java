package com.bigacl.authz.test.internal;

import com.bigacl.authz.test.MockAuthzAssertionError;
import com.bigacl.authz.test.RecordedEvaluation;
import com.bigacl.authz.test.RecordedEvaluation.Outcome;
import com.bigacl.authz.test.VerifySpec;

import java.util.List;
import java.util.function.IntPredicate;

/**
 * A verification being written through the fluent API.
 */
final class DefaultVerifySpec extends AbstractRequestSpec<VerifySpec> implements VerifySpec {

    private final MockAuthzState state;
    private final OpenChain chain;

    DefaultVerifySpec(MockAuthzState state, OpenChain chain) {
        this.state = state;
        this.chain = chain;
    }

    @Override
    VerifySpec self() {
        return this;
    }

    @Override
    public void once() {
        times(1);
    }

    @Override
    public void times(int expected) {
        if (expected < 0) {
            throw new IllegalArgumentException("expected must not be negative: " + expected);
        }
        check(matching(), count -> count == expected,
                expected == 0 ? "no evaluation" : "exactly " + Diagnostics.evaluations(expected));
    }

    @Override
    public void never() {
        times(0);
    }

    @Override
    public void atLeastOnce() {
        check(matching(), count -> count >= 1, "at least 1 evaluation");
    }

    @Override
    public void failed() {
        List<RecordedEvaluation> failures = matching().stream()
                .filter(evaluation -> evaluation.outcome() == Outcome.ERROR)
                .toList();
        check(failures, count -> count >= 1, "at least 1 evaluation that ended in a simulated PDP error,");
    }

    private List<RecordedEvaluation> matching() {
        RequestCriteria criteria = criteria();
        return state.evaluations().stream()
                .filter(evaluation -> criteria.matches(evaluation.request()))
                .toList();
    }

    private void check(List<RecordedEvaluation> found, IntPredicate expectation, String expected) {
        state.closeChain(chain);
        if (!expectation.test(found.size())) {
            List<RecordedEvaluation> all = state.evaluations();
            throw new MockAuthzAssertionError("authz-test: verification failed.\n\n"
                    + "  Expected: " + expected + " matching: " + criteria().describe() + "\n"
                    + "  Actual:   " + found.size() + "\n\n"
                    + Diagnostics.recorded(all));
        }
        state.markVerified(found);
    }
}
