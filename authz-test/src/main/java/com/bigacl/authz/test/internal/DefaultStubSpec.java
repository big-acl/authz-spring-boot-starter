package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.pdp.PolicyEvaluationException.ErrorCode;
import com.bigacl.authz.test.StubSpec;
import com.bigacl.authz.test.Stubbing;

/**
 * A rule being declared through the fluent API.
 */
final class DefaultStubSpec extends AbstractRequestSpec<StubSpec> implements StubSpec {

    private final MockAuthzState state;
    private final OpenChain chain;

    DefaultStubSpec(MockAuthzState state, OpenChain chain) {
        this.state = state;
        this.chain = chain;
    }

    @Override
    StubSpec self() {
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
        Rule rule = new Rule(criteria(), answer, false, RuleOrigin.FLUENT, chain.declarationSite());
        state.addRule(rule);
        state.closeChain(chain);
        return new DefaultStubbing(rule);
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
