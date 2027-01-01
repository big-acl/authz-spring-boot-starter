package com.bigacl.authz.test.internal;

import com.bigacl.authz.test.MockAuthzAssertionError;
import com.bigacl.authz.test.RecordedEvaluation;
import com.bigacl.authz.test.RecordedEvaluation.Outcome;
import com.bigacl.authz.test.Strictness;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * What is checked when a test ends: the places where the simulation and the application
 * disagreed, which the assertions of the test may not have noticed.
 */
public final class EndOfTestChecks {

    private EndOfTestChecks() {
    }

    /**
     * @return one error describing every finding, or empty when there is none
     */
    public static Optional<MockAuthzAssertionError> run(MockAuthzState state) {
        List<String> findings = new ArrayList<>();
        if (state.strictness() == Strictness.STRICT) {
            unmatchedRequests(state, findings);
            unusedRules(state, findings);
        }
        unfinishedChains(state, findings);
        unattributedRequests(state, findings);

        if (findings.isEmpty()) {
            return Optional.empty();
        }
        String message = findings.size() == 1
                ? "authz-test: " + findings.get(0)
                : "authz-test: this test has several problems.\n\n" + String.join("\n\n", findings);
        return Optional.of(new MockAuthzAssertionError(message));
    }

    private static void unmatchedRequests(MockAuthzState state, List<String> findings) {
        List<RecordedEvaluation> unmatched = state.evaluations().stream()
                .filter(evaluation -> evaluation.outcome() == Outcome.UNMATCHED)
                .toList();
        if (unmatched.isEmpty()) {
            return;
        }
        StringBuilder text = new StringBuilder(count(unmatched.size(), "authorization request"))
                .append(" matched no rule and ").append(wasOrWere(unmatched.size())).append(" denied:");
        unmatched.forEach(evaluation -> text.append("\n  ").append(Diagnostics.describe(evaluation)));
        text.append("\nDeclare a rule for ").append(unmatched.size() == 1 ? "it" : "them")
                .append(", or switch the test to lenient mode with authz.lenient().");
        findings.add(text.toString());
    }

    private static void unusedRules(MockAuthzState state, List<String> findings) {
        List<Rule> unused = state.rules().stream()
                .filter(rule -> !rule.isLenient() && rule.hits() == 0)
                .toList();
        if (unused.isEmpty()) {
            return;
        }
        StringBuilder text = new StringBuilder(count(unused.size(), "rule"))
                .append(' ').append(wasOrWere(unused.size())).append(" never matched:");
        for (Rule rule : unused) {
            text.append("\n  ").append(rule.describe());
            if (rule.declarationSite() != null) {
                text.append("\n      ").append(rule.origin() == RuleOrigin.FLUENT ? "at " : "")
                        .append(rule.declarationSite());
            }
        }
        text.append("\nCheck that the secured call goes through Spring method security, or mark ")
                .append(unused.size() == 1 ? "the rule" : "these rules").append(" with .lenient().");
        findings.add(text.toString());
    }

    private static void unfinishedChains(MockAuthzState state, List<String> findings) {
        List<OpenChain> unfinished = state.unfinishedChains();
        if (unfinished.isEmpty()) {
            return;
        }
        StringBuilder text = new StringBuilder(count(unfinished.size(), "call chain"))
                .append(unfinished.size() == 1 ? " has" : " have").append(" no terminal call and did nothing:");
        unfinished.forEach(chain -> text.append("\n  ").append(chain.kind()).append(" at ").append(chain.declarationSite()));
        text.append("\nEnd a when() chain with thenPermit(), thenDeny()… and a verify() chain with once(), never()…");
        findings.add(text.toString());
    }

    private static void unattributedRequests(MockAuthzState state, List<String> findings) {
        List<UnattributedRequest> unattributed = state.unattributedRequests();
        if (unattributed.isEmpty()) {
            return;
        }
        StringBuilder text = new StringBuilder(count(unattributed.size(), "authorization request"))
                .append(" could not be attributed to one test and ").append(wasOrWere(unattributed.size()))
                .append(" denied:");
        unattributed.forEach(request -> text.append("\n  ").append(Diagnostics.describe(request.request()))
                .append("  (thread ").append(request.threadName()).append(')'));
        text.append("\nThe evaluation ran on a thread that belongs to none of the tests running in parallel;")
                .append(" this test may not be the one that caused it.");
        findings.add(text.toString());
    }

    private static String count(int count, String noun) {
        return count + " " + noun + (count == 1 ? "" : "s");
    }

    private static String wasOrWere(int count) {
        return count == 1 ? "was" : "were";
    }
}
