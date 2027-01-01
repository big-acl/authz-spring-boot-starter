package com.bigacl.authz.test;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.core.pdp.PolicyEvaluationException;
import com.bigacl.authz.test.internal.Answer;
import com.bigacl.authz.test.internal.MockAuthzState;

import java.util.Objects;
import java.util.function.Supplier;

/**
 * A {@link PolicyDecisionPoint} that answers from the rules declared by the current test
 * instead of calling a real PDP, and records every request it receives.
 * <p>
 * A request that matches no rule is <strong>denied</strong>. The denial is returned as a
 * response and not raised as an exception, so that the outcome does not depend on the
 * {@code authz.fail-closed} setting of the application under test.
 * <p>
 * The instance holds no rule and no recording itself: both belong to the state of the
 * current test.
 */
public final class MockPolicyDecisionPoint implements PolicyDecisionPoint {

    /**
     * The value returned by {@link #getType()}.
     */
    public static final String TYPE = Answer.PDP_TYPE;

    private final Supplier<MockAuthzState> currentState;

    /**
     * For the test infrastructure of this module: applications do not create this class
     * themselves.
     *
     * @param currentState gives the state of the test on behalf of which a request is evaluated
     */
    public MockPolicyDecisionPoint(Supplier<MockAuthzState> currentState) {
        this.currentState = Objects.requireNonNull(currentState, "currentState must not be null");
    }

    /**
     * Answers with the most recently declared rule that matches the request.
     *
     * @throws PolicyEvaluationException when the matching rule simulates a technical failure
     */
    @Override
    public AuthzResponse evaluate(AuthzRequest request) {
        return currentState.get().evaluate(request);
    }

    @Override
    public String getType() {
        return TYPE;
    }

    @Override
    public boolean isHealthy() {
        return true;
    }
}
