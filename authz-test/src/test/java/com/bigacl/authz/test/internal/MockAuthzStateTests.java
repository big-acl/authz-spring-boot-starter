package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.pdp.PolicyEvaluationException;
import com.bigacl.authz.core.pdp.PolicyEvaluationException.ErrorCode;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static com.bigacl.authz.test.internal.RequestCriteriaTests.request;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MockAuthzStateTests {

    private static final AuthzRequest DELETE_DOC_9 = request("user", "alice", "delete", "Document", "9");

    private final MockAuthzState state = new MockAuthzState();

    @Test
    void aRequestMatchingNoRuleIsUnmatched() {
        assertThat(state.resolve(DELETE_DOC_9)).isEmpty();

        state.addRule(rule(RequestCriteria.any().resource("Invoice"), Answer.permit()));

        assertThat(state.resolve(DELETE_DOC_9)).isEmpty();
    }

    @Test
    void theLastDeclaredMatchingRuleWins() {
        Rule permitDocuments = rule(RequestCriteria.any().resource("Document"), Answer.permit());
        Rule denyDelete = rule(RequestCriteria.any().resource("Document").action("delete"), Answer.deny());
        Rule failOnDoc9 = rule(RequestCriteria.any().resource("Document", "9"), Answer.error(ErrorCode.CONNECTION_ERROR));
        state.addRule(permitDocuments);
        state.addRule(denyDelete);
        state.addRule(failOnDoc9);

        assertThat(state.resolve(request("user", "alice", "read", "Document", "1"))).containsSame(permitDocuments);
        assertThat(state.resolve(request("user", "alice", "delete", "Document", "1"))).containsSame(denyDelete);
        assertThat(state.resolve(DELETE_DOC_9)).containsSame(failOnDoc9);
        assertThat(state.resolve(request("user", "alice", "read", "Invoice", "7"))).isEmpty();
    }

    @Test
    void aLaterBroadRuleWinsOverAnEarlierSpecificOne() {
        Rule specific = rule(RequestCriteria.any().subject("user", "alice").action("delete").resource("Document", "9"),
                Answer.deny());
        Rule broad = rule(RequestCriteria.any(), Answer.permit());
        state.addRule(specific);
        state.addRule(broad);

        assertThat(state.resolve(DELETE_DOC_9)).containsSame(broad);
        assertThat(specific.hits()).isZero();
    }

    @Test
    void onlyTheWinningRuleCountsAHit() {
        Rule shadowed = rule(RequestCriteria.any().resource("Document"), Answer.permit());
        Rule winner = rule(RequestCriteria.any().action("delete"), Answer.deny());
        Rule unrelated = rule(RequestCriteria.any().resource("Invoice"), Answer.permit());
        state.addRule(shadowed);
        state.addRule(winner);
        state.addRule(unrelated);

        state.resolve(DELETE_DOC_9);
        state.resolve(DELETE_DOC_9);

        assertThat(winner.hits()).isEqualTo(2);
        assertThat(shadowed.hits()).isZero();
        assertThat(unrelated.hits()).isZero();
    }

    @Test
    void anUnmatchedRequestCountsNoHit() {
        Rule rule = rule(RequestCriteria.any().resource("Invoice"), Answer.permit());
        state.addRule(rule);

        state.resolve(DELETE_DOC_9);

        assertThat(rule.hits()).isZero();
    }

    @Test
    void rulesAreExposedInDeclarationOrderAsASnapshot() {
        Rule first = rule(RequestCriteria.any(), Answer.permit());
        state.addRule(first);
        List<Rule> snapshot = state.rules();
        Rule second = rule(RequestCriteria.any(), Answer.deny());
        state.addRule(second);

        assertThat(snapshot).containsExactly(first);
        assertThat(state.rules()).containsExactly(first, second);
        assertThatThrownBy(() -> snapshot.add(second)).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void answersProduceTheExpectedResponses() {
        assertThat(Answer.permit().apply(DELETE_DOC_9).isPermit()).isTrue();
        assertThat(Answer.deny().apply(DELETE_DOC_9).isDeny()).isTrue();
        assertThat(Answer.deny("not the owner").apply(DELETE_DOC_9)).satisfies(response -> {
            assertThat(response.isDeny()).isTrue();
            assertThat(response.getReason()).isEqualTo("not the owner");
        });
        assertThatThrownBy(() -> Answer.error(ErrorCode.TIMEOUT).apply(DELETE_DOC_9))
                .isInstanceOfSatisfying(PolicyEvaluationException.class, exception -> {
                    assertThat(exception.getErrorCode()).isEqualTo(ErrorCode.TIMEOUT);
                    assertThat(exception.getPdpType()).isEqualTo("mock");
                });
    }

    @Test
    void aRuleDescribesItsCriteriaAndAnswer() {
        assertThat(rule(RequestCriteria.any().action("read").resource("Document", "123"), Answer.permit()).describe())
                .isEqualTo("action=read, resource=Document/123 → PERMIT");
        assertThat(rule(RequestCriteria.any(), Answer.deny("closed")).describe())
                .isEqualTo("any request → DENY (closed)");
        assertThat(rule(RequestCriteria.any().resource("Document"), Answer.error(ErrorCode.CONNECTION_ERROR)).describe())
                .isEqualTo("resource=Document → ERROR CONNECTION_ERROR");
    }

    @Test
    void aRuleKeepsItsMetadata() {
        Rule rule = new Rule(RequestCriteria.any(), Answer.permit(), true, RuleOrigin.CLASS_ANNOTATION, "SomeTests");

        assertThat(rule.isLenient()).isTrue();
        assertThat(rule.origin()).isEqualTo(RuleOrigin.CLASS_ANNOTATION);
        assertThat(rule.origin().label()).isEqualTo("class");
        assertThat(rule.declarationSite()).isEqualTo("SomeTests");
    }

    @Test
    void concurrentEvaluationsAndDeclarationsAreSafe() throws Exception {
        int threads = 8;
        int evaluationsPerThread = 2_000;
        Rule rule = rule(RequestCriteria.any().resource("Document"), Answer.permit());
        state.addRule(rule);
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        try {
            for (int t = 0; t < threads; t++) {
                executor.submit(() -> {
                    start.await();
                    for (int i = 0; i < evaluationsPerThread; i++) {
                        state.resolve(DELETE_DOC_9);
                        if (i % 100 == 0) {
                            // never matches: must not disturb evaluations in progress
                            state.addRule(rule(RequestCriteria.any().resource("Invoice"), Answer.deny()));
                        }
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

        assertThat(rule.hits()).isEqualTo(threads * evaluationsPerThread);
    }

    private static Rule rule(RequestCriteria criteria, Answer answer) {
        return new Rule(criteria, answer, false, RuleOrigin.FLUENT, null);
    }
}
