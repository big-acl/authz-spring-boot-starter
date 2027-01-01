package com.bigacl.authz.test;

import com.bigacl.authz.core.model.Action;
import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;
import com.bigacl.authz.core.model.Resource;
import com.bigacl.authz.core.model.Subject;
import com.bigacl.authz.core.pdp.PolicyEvaluationException;
import com.bigacl.authz.core.pdp.PolicyEvaluationException.ErrorCode;
import com.bigacl.authz.test.RecordedEvaluation.Outcome;
import com.bigacl.authz.test.internal.DefaultMockAuthz;
import com.bigacl.authz.test.internal.MockAuthzState;
import com.bigacl.authz.test.internal.MockAuthzStateHolder;
import com.bigacl.authz.test.internal.OpenChain;
import com.bigacl.authz.test.internal.Rule;
import com.bigacl.authz.test.internal.RuleOrigin;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class FluentStubbingTests {

    private final MockAuthzStateHolder holder = new MockAuthzStateHolder();

    private final MockAuthzState state = holder.begin();

    private final MockAuthz authz = new DefaultMockAuthz(holder);

    private final MockPolicyDecisionPoint pdp = new MockPolicyDecisionPoint(holder);

    // --- criteria

    @Test
    void omittedCriteriaMatchEverything() {
        authz.when().thenPermit();

        assertThat(outcome("user", "alice", "read", "Document", "1")).isEqualTo(Outcome.PERMIT);
        assertThat(outcome("service", "batch", "purge", "Invoice", null)).isEqualTo(Outcome.PERMIT);
    }

    @Test
    void subjectIdNarrowsTheRule() {
        authz.when().subject("alice").thenPermit();

        assertThat(outcome("user", "alice", "read", "Document", "1")).isEqualTo(Outcome.PERMIT);
        assertThat(outcome("service", "alice", "read", "Document", "1")).isEqualTo(Outcome.PERMIT);
        assertThat(outcome("user", "bob", "read", "Document", "1")).isEqualTo(Outcome.UNMATCHED);
    }

    @Test
    void subjectTypeAndIdNarrowTheRule() {
        authz.when().subject("user", "alice").thenPermit();

        assertThat(outcome("user", "alice", "read", "Document", "1")).isEqualTo(Outcome.PERMIT);
        assertThat(outcome("service", "alice", "read", "Document", "1")).isEqualTo(Outcome.UNMATCHED);
    }

    @Test
    void actionNarrowsTheRule() {
        authz.when().action("read").thenPermit();

        assertThat(outcome("user", "alice", "read", "Document", "1")).isEqualTo(Outcome.PERMIT);
        assertThat(outcome("user", "alice", "write", "Document", "1")).isEqualTo(Outcome.UNMATCHED);
    }

    @Test
    void resourceTypeNarrowsTheRule() {
        authz.when().resource("Document").thenPermit();

        assertThat(outcome("user", "alice", "read", "Document", "1")).isEqualTo(Outcome.PERMIT);
        assertThat(outcome("user", "alice", "create", "Document", null)).isEqualTo(Outcome.PERMIT);
        assertThat(outcome("user", "alice", "read", "Invoice", "1")).isEqualTo(Outcome.UNMATCHED);
    }

    @Test
    void resourceTypeAndIdNarrowTheRule() {
        authz.when().resource("Document", "1").thenPermit();

        assertThat(outcome("user", "alice", "read", "Document", "1")).isEqualTo(Outcome.PERMIT);
        assertThat(outcome("user", "alice", "read", "Document", "2")).isEqualTo(Outcome.UNMATCHED);
    }

    @Test
    void resourceWithoutIdNarrowsTheRule() {
        authz.when().resourceWithoutId("Document").thenPermit();

        assertThat(outcome("user", "alice", "create", "Document", null)).isEqualTo(Outcome.PERMIT);
        assertThat(outcome("user", "alice", "read", "Document", "1")).isEqualTo(Outcome.UNMATCHED);
    }

    @Test
    void criteriaCombine() {
        authz.when().subject("user", "alice").action("delete").resource("Document", "1").thenDeny();

        assertThat(outcome("user", "alice", "delete", "Document", "1")).isEqualTo(Outcome.DENY);
        assertThat(outcome("user", "alice", "delete", "Document", "2")).isEqualTo(Outcome.UNMATCHED);
        assertThat(outcome("user", "bob", "delete", "Document", "1")).isEqualTo(Outcome.UNMATCHED);
    }

    // --- terminals

    @Test
    void thenPermitRegistersAPermit() {
        authz.when().thenPermit();

        assertThat(evaluate().isPermit()).isTrue();
        assertThat(state.rules()).singleElement().extracting(Rule::describe).isEqualTo("any request → PERMIT");
    }

    @Test
    void thenDenyRegistersADeny() {
        authz.when().thenDeny();

        AuthzResponse response = evaluate();

        assertThat(response.isDeny()).isTrue();
        assertThat(response.getReason()).isNull();
    }

    @Test
    void thenDenyWithReasonCarriesTheReason() {
        authz.when().thenDeny("archived");

        assertThat(evaluate().getReason()).isEqualTo("archived");
    }

    @Test
    void thenErrorThrowsWithTheGivenCode() {
        authz.when().thenError(ErrorCode.POLICY_NOT_FOUND);

        assertThat(thrownErrorCode()).isEqualTo(ErrorCode.POLICY_NOT_FOUND);
    }

    @Test
    void thenUnavailableIsAConnectionError() {
        authz.when().thenUnavailable();

        assertThat(thrownErrorCode()).isEqualTo(ErrorCode.CONNECTION_ERROR);
    }

    @Test
    void thenTimeoutIsATimeoutAndDoesNotBlock() {
        authz.when().thenTimeout();

        ErrorCode code = assertTimeoutPreemptively(Duration.ofSeconds(1), this::thrownErrorCode);

        assertThat(code).isEqualTo(ErrorCode.TIMEOUT);
    }

    @Test
    void permitAllAndDenyAllAreCatchAllRules() {
        authz.permitAll();
        assertThat(evaluate().isPermit()).isTrue();

        authz.denyAll();
        assertThat(evaluate().isDeny()).isTrue();

        assertThat(state.rules()).extracting(Rule::describe)
                .containsExactly("any request → PERMIT", "any request → DENY");
    }

    // --- registration

    @Test
    void aLaterRuleOverridesAnEarlierOneForTheRequestsBothMatch() {
        authz.when().resource("Document").thenPermit();
        authz.when().action("delete").thenDeny();

        assertThat(outcome("user", "alice", "read", "Document", "1")).isEqualTo(Outcome.PERMIT);
        assertThat(outcome("user", "alice", "delete", "Document", "1")).isEqualTo(Outcome.DENY);
    }

    @Test
    void rulesAreFluentStrictAndKnowWhereTheyWereDeclared() {
        int line = currentLine(); authz.when().action("read").thenPermit();

        assertThat(state.rules()).singleElement().satisfies(rule -> {
            assertThat(rule.origin()).isEqualTo(RuleOrigin.FLUENT);
            assertThat(rule.isLenient()).isFalse();
            assertThat(rule.declarationSite()).isEqualTo(
                    "FluentStubbingTests.rulesAreFluentStrictAndKnowWhereTheyWereDeclared(FluentStubbingTests.java:"
                            + line + ")");
        });
    }

    @Test
    void lenientMarksTheRule() {
        authz.when().resource("Document").thenPermit().lenient();
        authz.permitAll().lenient();
        authz.when().thenDeny();

        assertThat(state.rules()).extracting(Rule::isLenient).containsExactly(true, true, false);
    }

    @Test
    void aSubjectOrResourceCriterionGivenTwiceReplacesTheFirst() {
        authz.when().resource("Document", "1").resource("Invoice").thenPermit();

        assertThat(outcome("user", "alice", "read", "Invoice", "9")).isEqualTo(Outcome.PERMIT);
        assertThat(outcome("user", "alice", "read", "Document", "1")).isEqualTo(Outcome.UNMATCHED);
    }

    // --- unfinished chains

    @Test
    void aChainWithoutTerminalRegistersNoRuleAndIsListedAsUnfinished() {
        int line = currentLine(); authz.when().action("read").resource("Document");

        assertThat(state.rules()).isEmpty();
        assertThat(state.unfinishedChains()).singleElement().satisfies(chain -> {
            assertThat(chain.kind()).isEqualTo("when()");
            assertThat(chain.declarationSite()).isEqualTo(
                    "FluentStubbingTests.aChainWithoutTerminalRegistersNoRuleAndIsListedAsUnfinished"
                            + "(FluentStubbingTests.java:" + line + ")");
        });
    }

    @Test
    void aCompletedChainIsNotListedAsUnfinished() {
        authz.when().action("read").thenPermit();
        authz.permitAll();
        authz.denyAll();

        assertThat(state.unfinishedChains()).isEmpty();
    }

    @Test
    void onlyTheUnfinishedChainsAreListed() {
        authz.when().thenPermit();
        authz.when().action("a");
        authz.when().thenDeny();
        authz.when().action("b");

        assertThat(state.unfinishedChains()).extracting(OpenChain::kind).containsExactly("when()", "when()");
        assertThat(state.rules()).hasSize(2);
    }

    @Test
    void nullCriteriaAreRejected() {
        assertThatThrownBy(() -> authz.when().action(null)).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> authz.when().resource("Document", null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("resourceWithoutId");
    }

    // --- helpers

    private Outcome outcome(String subjectType, String subjectId, String action, String resourceType, String resourceId) {
        int before = state.evaluations().size();
        try {
            pdp.evaluate(new AuthzRequest(new Subject(subjectType, subjectId),
                    new Resource(resourceType, resourceId), new Action(action)));
        } catch (PolicyEvaluationException expected) {
            // recorded as ERROR
        }
        return state.evaluations().get(before).outcome();
    }

    private AuthzResponse evaluate() {
        return pdp.evaluate(new AuthzRequest(new Subject("user", "alice"),
                new Resource("Document", "1"), new Action("read")));
    }

    private ErrorCode thrownErrorCode() {
        try {
            evaluate();
        } catch (PolicyEvaluationException exception) {
            return exception.getErrorCode();
        }
        throw new AssertionError("expected a PolicyEvaluationException");
    }

    private static int currentLine() {
        return StackWalker.getInstance().walk(frames -> frames.skip(1).findFirst().orElseThrow().getLineNumber());
    }
}
