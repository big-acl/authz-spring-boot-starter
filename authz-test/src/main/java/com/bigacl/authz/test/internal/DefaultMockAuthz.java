package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.MockAuthzAssertionError;
import com.bigacl.authz.test.RecordedEvaluation;
import com.bigacl.authz.test.Strictness;
import com.bigacl.authz.test.StubSpec;
import com.bigacl.authz.test.Stubbing;
import com.bigacl.authz.test.VerifySpec;

import java.util.List;
import java.util.Objects;

/**
 * {@link MockAuthz} over the state of the current test.
 */
public final class DefaultMockAuthz implements MockAuthz {

    private final MockAuthzStateHolder holder;

    /**
     * @param holder attributes each call to the test on behalf of which it is made
     */
    public DefaultMockAuthz(MockAuthzStateHolder holder) {
        this.holder = Objects.requireNonNull(holder, "holder must not be null");
    }

    @Override
    public StubSpec when() {
        MockAuthzState state = holder.requireState("when()");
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
    public MockAuthz lenient() {
        holder.requireState("lenient()").setStrictness(Strictness.LENIENT);
        return this;
    }

    @Override
    public List<AuthzRequest> requests() {
        return holder.requireState("requests()").evaluations().stream().map(RecordedEvaluation::request).toList();
    }

    @Override
    public List<RecordedEvaluation> evaluations() {
        return holder.requireState("evaluations()").evaluations();
    }

    @Override
    public VerifySpec verify() {
        MockAuthzState state = holder.requireState("verify()");
        return new DefaultVerifySpec(state, state.openChain("verify()", DeclarationSite.ofCaller()));
    }

    @Override
    public void verifyNoInteractions() {
        List<RecordedEvaluation> evaluations = holder.requireState("verifyNoInteractions()").evaluations();
        if (!evaluations.isEmpty()) {
            throw new MockAuthzAssertionError("authz-test: expected no authorization request, but the PDP received "
                    + evaluations.size() + ".\n\n" + Diagnostics.recorded(evaluations));
        }
    }

    @Override
    public void verifyNoMoreInteractions() {
        MockAuthzState state = holder.requireState("verifyNoMoreInteractions()");
        List<RecordedEvaluation> unverified = state.unverifiedEvaluations();
        if (!unverified.isEmpty()) {
            throw new MockAuthzAssertionError("authz-test: " + Diagnostics.evaluations(unverified.size())
                    + (unverified.size() == 1 ? " was" : " were") + " not verified.\n\n"
                    + Diagnostics.list("Not verified:", unverified) + "\n\n"
                    + Diagnostics.recorded(state.evaluations()));
        }
    }
}
