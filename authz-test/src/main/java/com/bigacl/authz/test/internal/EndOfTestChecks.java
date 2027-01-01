package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.test.MockAuthzAssertionError;
import com.bigacl.authz.test.RecordedEvaluation;
import com.bigacl.authz.test.RecordedEvaluation.Outcome;
import com.bigacl.authz.test.Strictness;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * What is checked when a test ends: the places where the simulation and the application
 * disagreed, which the assertions of the test may not have noticed.
 * <p>
 * The messages are meant to let the author fix the test without a debugger: what the
 * application actually asked, which rules were active, and why none of them applied.
 */
public final class EndOfTestChecks {

    private EndOfTestChecks() {
    }

    /**
     * @return one error describing every finding, or empty when there is none
     */
    public static Optional<MockAuthzAssertionError> run(MockAuthzState state) {
        List<Rule> rules = state.rules();
        List<RecordedEvaluation> evaluations = state.evaluations();
        List<String> findings = new ArrayList<>();
        if (state.strictness() == Strictness.STRICT) {
            unmatchedRequests(rules, evaluations).ifPresent(findings::add);
            unusedRules(rules, evaluations).ifPresent(findings::add);
        }
        unfinishedChains(state.unfinishedChains()).ifPresent(findings::add);
        unattributedRequests(state.unattributedRequests()).ifPresent(findings::add);

        if (findings.isEmpty()) {
            return Optional.empty();
        }
        if (findings.size() == 1) {
            return Optional.of(new MockAuthzAssertionError("authz-test: " + findings.get(0)));
        }
        StringBuilder message = new StringBuilder("authz-test: ").append(findings.size())
                .append(" checks failed at the end of this test.");
        for (int i = 0; i < findings.size(); i++) {
            message.append("\n\n").append(i + 1).append(") ").append(findings.get(i));
        }
        return Optional.of(new MockAuthzAssertionError(message.toString()));
    }

    // --- a request matched no rule

    private static Optional<String> unmatchedRequests(List<Rule> rules, List<RecordedEvaluation> evaluations) {
        List<RecordedEvaluation> unmatched = evaluations.stream()
                .filter(evaluation -> evaluation.outcome() == Outcome.UNMATCHED)
                .toList();
        if (unmatched.isEmpty()) {
            return Optional.empty();
        }
        boolean single = unmatched.size() == 1;
        StringBuilder text = new StringBuilder(Diagnostics.count(unmatched.size(), "authorization request"))
                .append(" matched no rule.");
        for (RecordedEvaluation evaluation : unmatched) {
            text.append("\n\n").append(Diagnostics.requestBlock("#" + evaluation.sequence(),
                    evaluation.request(), evaluation.threadName()));
        }

        if (rules.isEmpty()) {
            text.append("\n\nNo rule is active in this test.");
        } else {
            text.append("\n\nRules active in this test (newest first):\n").append(Diagnostics.ruleList(rules, rules));
            List<String> closest = new ArrayList<>();
            for (RecordedEvaluation evaluation : unmatched) {
                closestRule(rules, evaluation.request()).ifPresent(rule -> closest.add(
                        "Closest rule" + (single ? "" : " for #" + evaluation.sequence()) + ": ["
                                + (rules.indexOf(rule) + 1) + "] — differs on: "
                                + String.join(", ", rule.criteria().failedCriteria(evaluation.request())) + "."));
            }
            if (!closest.isEmpty()) {
                text.append("\n\n").append(String.join("\n", closest));
            }
        }

        Set<String> suggestions = new LinkedHashSet<>();
        unmatched.forEach(evaluation -> suggestions.add(Diagnostics.suggestedRule(evaluation.request())));
        text.append(single
                ? "\n\nThe request was DENIED. Add a rule for it, e.g."
                : "\n\nThe requests were DENIED. Add a rule for each of them, e.g.");
        suggestions.forEach(suggestion -> text.append("\n  ").append(suggestion));
        text.append("\nor switch this test to lenient mode with authz.lenient().");
        return Optional.of(text.toString());
    }

    /**
     * The rule that satisfies the most criteria, provided it satisfies at least one. The
     * most recent rule wins a tie.
     */
    private static Optional<Rule> closestRule(List<Rule> rules, AuthzRequest request) {
        Rule closest = null;
        int best = 0;
        for (Rule rule : rules) {
            int satisfied = rule.criteria().size() - rule.criteria().failedCriteria(request).size();
            if (satisfied > 0 && satisfied >= best) {
                closest = rule;
                best = satisfied;
            }
        }
        return Optional.ofNullable(closest);
    }

    // --- a rule was never matched

    private static Optional<String> unusedRules(List<Rule> rules, List<RecordedEvaluation> evaluations) {
        List<Rule> unused = rules.stream()
                .filter(rule -> !rule.isLenient() && rule.hits() == 0)
                .toList();
        if (unused.isEmpty()) {
            return Optional.empty();
        }
        StringBuilder text = new StringBuilder(Diagnostics.count(unused.size(), "rule"))
                .append(unused.size() == 1 ? " was" : " were").append(" never matched.\n\n")
                .append(Diagnostics.ruleList(rules, unused));

        if (evaluations.isEmpty()) {
            text.append("""


                    No authorization request was evaluated during this test.
                    Likely causes:
                      - method security is not enabled in this test context (@EnableMethodSecurity not imported);
                      - the secured bean is not a Spring proxy, or the method was called through `this`;
                      - the call was rejected before reaching the PDP (no authentication, null target).""");
        } else {
            text.append("\n\n").append(Diagnostics.list("Requests evaluated during this test:", evaluations));
            List<String> closest = new ArrayList<>();
            for (Rule rule : unused) {
                closestRequest(rule, evaluations).ifPresent(evaluation -> {
                    List<String> differences = rule.criteria().failedCriteria(evaluation.request());
                    closest.add("Closest request to [" + (rules.indexOf(rule) + 1) + "]: #" + evaluation.sequence()
                            + (differences.isEmpty()
                            ? " — it matches, but a rule declared later answered: " + evaluation.matchedRule() + "."
                            : " — differs on: " + String.join(", ", differences) + "."));
                });
            }
            if (!closest.isEmpty()) {
                text.append("\n\n").append(String.join("\n", closest));
            }
        }
        text.append(unused.size() == 1
                ? "\nIf the rule is an intentional default, declare it at class level or mark it lenient."
                : "\nIf a rule is an intentional default, declare it at class level or mark it lenient.");
        return Optional.of(text.toString());
    }

    /**
     * The first request that satisfies the most criteria of the rule, provided it satisfies
     * at least one.
     */
    private static Optional<RecordedEvaluation> closestRequest(Rule rule, List<RecordedEvaluation> evaluations) {
        RecordedEvaluation closest = null;
        int best = 0;
        for (RecordedEvaluation evaluation : evaluations) {
            int satisfied = rule.criteria().size() - rule.criteria().failedCriteria(evaluation.request()).size();
            if (satisfied > best) {
                closest = evaluation;
                best = satisfied;
            }
        }
        return Optional.ofNullable(closest);
    }

    // --- a chain has no terminal call

    private static Optional<String> unfinishedChains(List<OpenChain> unfinished) {
        if (unfinished.isEmpty()) {
            return Optional.empty();
        }
        StringBuilder text = new StringBuilder(Diagnostics.count(unfinished.size(), "call chain"))
                .append(unfinished.size() == 1 ? " has" : " have").append(" no terminal call and did nothing.\n");
        unfinished.forEach(chain -> text.append("\n  ").append(chain.kind()).append(" at ").append(chain.declarationSite()));
        text.append('\n');
        if (unfinished.stream().anyMatch(chain -> chain.kind().equals("when()"))) {
            text.append("\nA when() chain must end with thenPermit(), thenDeny(), thenError(), thenUnavailable()"
                    + " or thenTimeout().");
        }
        if (unfinished.stream().anyMatch(chain -> chain.kind().equals("verify()"))) {
            text.append("\nA verify() chain must end with once(), times(), never(), atLeastOnce() or failed().");
        }
        return Optional.of(text.toString());
    }

    // --- a request could not be attributed to one test

    private static Optional<String> unattributedRequests(List<UnattributedRequest> unattributed) {
        if (unattributed.isEmpty()) {
            return Optional.empty();
        }
        boolean single = unattributed.size() == 1;
        StringBuilder text = new StringBuilder(Diagnostics.count(unattributed.size(), "authorization request"))
                .append(" could not be attributed to one test.");
        unattributed.forEach(request -> text.append("\n\n")
                .append(Diagnostics.requestBlock("-", request.request(), request.threadName())));
        text.append(single
                ? "\n\nIt was evaluated on a thread that belongs to none of the tests running in parallel, and was DENIED."
                : "\n\nThey were evaluated on threads that belong to none of the tests running in parallel, and were DENIED.");
        text.append("""

                This test may not be the one that caused it. To avoid this, run the test class on a single thread
                (@Execution(SAME_THREAD) and @Isolated), or keep it out of parallel execution.""");
        return Optional.of(text.toString());
    }
}
