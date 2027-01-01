package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.MockAuthzAssertionError;
import com.bigacl.authz.test.RecordedEvaluation;
import com.bigacl.authz.test.StubSpec;
import com.bigacl.authz.test.Stubbing;
import com.bigacl.authz.test.VerifySpec;

import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * {@link MockAuthz} over the state of the current test.
 */
public final class DefaultMockAuthz implements MockAuthz {

    private final Supplier<MockAuthzState> currentState;

    /**
     * @param currentState gives the state of the test on behalf of which the call is made
     */
    public DefaultMockAuthz(Supplier<MockAuthzState> currentState) {
        this.currentState = Objects.requireNonNull(currentState, "currentState must not be null");
    }

    @Override
    public StubSpec when() {
        MockAuthzState state = currentState.get();
        return new DefaultStubSpec(state, state.openChain("when()", DeclarationSite.ofCaller()));
    }

    @Override
    public Stubbing permitAll() {
        return when().thenPermit();
    }

    @Override
    public Stubbing denyAll() {
        return when().thenDeny();
    }

    @Override
    public List<AuthzRequest> requests() {
        return currentState.get().evaluations().stream().map(RecordedEvaluation::request).toList();
    }

    @Override
    public List<RecordedEvaluation> evaluations() {
        return currentState.get().evaluations();
    }

    @Override
    public VerifySpec verify() {
        MockAuthzState state = currentState.get();
        return new DefaultVerifySpec(state, state.openChain("verify()", DeclarationSite.ofCaller()));
    }

    @Override
    public void verifyNoInteractions() {
        List<RecordedEvaluation> evaluations = currentState.get().evaluations();
        if (!evaluations.isEmpty()) {
            throw new MockAuthzAssertionError("authz-test: expected no authorization request, but the PDP received "
                    + evaluations.size() + ".\n\n" + Diagnostics.recorded(evaluations));
        }
    }

    @Override
    public void verifyNoMoreInteractions() {
        MockAuthzState state = currentState.get();
        List<RecordedEvaluation> unverified = state.unverifiedEvaluations();
        if (!unverified.isEmpty()) {
            throw new MockAuthzAssertionError("authz-test: " + Diagnostics.evaluations(unverified.size())
                    + (unverified.size() == 1 ? " was" : " were") + " not verified.\n\n"
                    + Diagnostics.list("Not verified:", unverified) + "\n\n"
                    + Diagnostics.recorded(state.evaluations()));
        }
    }
}
