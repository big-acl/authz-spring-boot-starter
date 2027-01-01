package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.pdp.PolicyEvaluationException.ErrorCode;
import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.StubSpec;
import com.bigacl.authz.test.Stubbing;

import java.util.Objects;
import java.util.function.Supplier;

/**
 * {@link MockAuthz} over the state of the current test.
 */
public final class DefaultMockAuthz implements MockAuthz {

    private final Supplier<MockAuthzState> currentState;

    /**
     * @param currentState gives the state of the test on behalf of which a rule is declared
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

    private static final class DefaultStubSpec implements StubSpec {

        private final MockAuthzState state;
        private final OpenChain chain;
        private RequestCriteria criteria = RequestCriteria.any();

        DefaultStubSpec(MockAuthzState state, OpenChain chain) {
            this.state = state;
            this.chain = chain;
        }

        @Override
        public StubSpec subject(String id) {
            criteria = criteria.subject(id);
            return this;
        }

        @Override
        public StubSpec subject(String type, String id) {
            criteria = criteria.subject(type, id);
            return this;
        }

        @Override
        public StubSpec action(String name) {
            criteria = criteria.action(name);
            return this;
        }

        @Override
        public StubSpec resource(String type) {
            criteria = criteria.resource(type);
            return this;
        }

        @Override
        public StubSpec resource(String type, String id) {
            criteria = criteria.resource(type, id);
            return this;
        }

        @Override
        public StubSpec resourceWithoutId(String type) {
            criteria = criteria.resourceWithoutId(type);
            return this;
        }

        @Override
        public Stubbing thenPermit() {
            return register(Answer.permit());
        }

        @Override
        public Stubbing thenDeny() {
            return register(Answer.deny());
        }

        @Override
        public Stubbing thenDeny(String reason) {
            return register(Answer.deny(reason));
        }

        @Override
        public Stubbing thenError(ErrorCode code) {
            return register(Answer.error(code));
        }

        @Override
        public Stubbing thenUnavailable() {
            return register(Answer.error(ErrorCode.CONNECTION_ERROR));
        }

        @Override
        public Stubbing thenTimeout() {
            return register(Answer.error(ErrorCode.TIMEOUT));
        }

        private Stubbing register(Answer answer) {
            Rule rule = new Rule(criteria, answer, false, RuleOrigin.FLUENT, chain.declarationSite());
            state.addRule(rule);
            state.closeChain(chain);
            return new DefaultStubbing(rule);
        }
    }

    private static final class DefaultStubbing implements Stubbing {

        private final Rule rule;

        DefaultStubbing(Rule rule) {
            this.rule = rule;
        }

        @Override
        public Stubbing lenient() {
            rule.markLenient();
            return this;
        }
    }
}
