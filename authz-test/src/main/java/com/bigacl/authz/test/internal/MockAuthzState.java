package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;
import com.bigacl.authz.test.RecordedEvaluation;
import com.bigacl.authz.test.RecordedEvaluation.Outcome;
import com.bigacl.authz.test.Strictness;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.ListIterator;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * The rules of one test and the requests evaluated during it.
 * <p>
 * Safe for concurrent use: a test may declare rules on its own thread while requests are
 * evaluated on others.
 */
public final class MockAuthzState {

    /**
     * The logger of the module for what happens during a test.
     */
    public static final String LOGGER_NAME = "com.bigacl.authz.test";

    /**
     * Key set to {@code true} in the context of the response to a request that matched no rule.
     */
    public static final String UNMATCHED_MARKER = "authz_test_unmatched";

    static final String UNMATCHED_REASON = "authz-test: no rule matches this request";

    private static final Logger logger = LoggerFactory.getLogger(LOGGER_NAME);

    private final List<Rule> rules = new CopyOnWriteArrayList<>();

    private final List<RecordedEvaluation> evaluations = new ArrayList<>();

    private final List<OpenChain> openChains = new CopyOnWriteArrayList<>();

    private final List<UnattributedRequest> unattributedRequests = new CopyOnWriteArrayList<>();

    /** Sequence numbers of the evaluations covered by a successful verification. */
    private final Set<Integer> verified = ConcurrentHashMap.newKeySet();

    private volatile Strictness strictness = Strictness.STRICT;

    /**
     * Whether unmatched requests and unused rules are findings at the end of the test.
     */
    public Strictness strictness() {
        return strictness;
    }

    public void setStrictness(Strictness strictness) {
        this.strictness = Objects.requireNonNull(strictness, "strictness must not be null");
    }

    /**
     * Adds a rule. It takes precedence over the rules declared before it.
     */
    public void addRule(Rule rule) {
        rules.add(Objects.requireNonNull(rule, "rule must not be null"));
    }

    /**
     * Registers a fluent chain that has been started. It stays listed by
     * {@link #unfinishedChains()} until {@link #closeChain(OpenChain)} is called.
     *
     * @param kind            the call that opens the chain, for example {@code when()}
     * @param declarationSite where the chain is opened
     */
    public OpenChain openChain(String kind, String declarationSite) {
        OpenChain chain = new OpenChain(kind, declarationSite);
        openChains.add(chain);
        return chain;
    }

    /**
     * Marks a chain as completed by its terminal call. Has no effect if it already is.
     */
    public void closeChain(OpenChain chain) {
        // List.remove would use equals: identity is what matters here
        openChains.removeIf(open -> open == chain);
    }

    /**
     * The chains that were started and never completed, in opening order. A chain without
     * terminal call has no effect, which is almost certainly a mistake in the test.
     * Immutable snapshot.
     */
    public List<OpenChain> unfinishedChains() {
        return List.copyOf(openChains);
    }

    /**
     * Finds the rule that answers the request: the most recently declared one that matches.
     * Its hit counter is incremented.
     *
     * @return the winning rule, or empty when no rule matches. There is no default rule:
     * an unmatched request must never be permitted by the caller.
     */
    public Optional<Rule> resolve(AuthzRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        // CopyOnWriteArrayList iterators work on a snapshot: safe against concurrent addRule
        ListIterator<Rule> iterator = rules.listIterator(rules.size());
        while (iterator.hasPrevious()) {
            Rule rule = iterator.previous();
            if (rule.matches(request)) {
                rule.recordHit();
                return Optional.of(rule);
            }
        }
        return Optional.empty();
    }

    /**
     * Answers the request with the winning rule and records the evaluation, whatever its
     * outcome.
     *
     * @return the response of the winning rule, or a deny response when no rule matches
     * @throws RuntimeException the failure simulated by the winning rule
     */
    public AuthzResponse evaluate(AuthzRequest request) {
        Optional<Rule> winner = resolve(request);
        if (winner.isEmpty()) {
            AuthzResponse response = AuthzResponse.deny(Map.of("reason", UNMATCHED_REASON, UNMATCHED_MARKER, true));
            record(request, Outcome.UNMATCHED, response, null, null);
            return response;
        }
        Rule rule = winner.get();
        AuthzResponse response;
        try {
            response = rule.answer().apply(request);
        } catch (RuntimeException failure) {
            record(request, Outcome.ERROR, null, failure, rule);
            throw failure;
        }
        record(request, response.isPermit() ? Outcome.PERMIT : Outcome.DENY, response, null, rule);
        return response;
    }

    /**
     * The evaluations in arrival order. Immutable snapshot.
     */
    public List<RecordedEvaluation> evaluations() {
        synchronized (evaluations) {
            return List.copyOf(evaluations);
        }
    }

    /**
     * Remembers that a request arrived on a thread that belongs to no test while this test
     * and others were running in parallel. The request was denied and answered by no rule;
     * any of those tests may be the one that caused it.
     */
    void recordUnattributedRequest(AuthzRequest request, String threadName) {
        unattributedRequests.add(new UnattributedRequest(request, threadName));
    }

    /**
     * The requests that could not be attributed to one test. Immutable snapshot.
     */
    public List<UnattributedRequest> unattributedRequests() {
        return List.copyOf(unattributedRequests);
    }

    /**
     * Remembers that the evaluations were covered by a successful verification.
     */
    public void markVerified(Collection<RecordedEvaluation> covered) {
        covered.forEach(evaluation -> verified.add(evaluation.sequence()));
    }

    /**
     * The evaluations that no successful verification has covered, in arrival order.
     */
    public List<RecordedEvaluation> unverifiedEvaluations() {
        return evaluations().stream()
                .filter(evaluation -> !verified.contains(evaluation.sequence()))
                .toList();
    }

    private void record(AuthzRequest request, Outcome outcome, AuthzResponse response,
            RuntimeException error, Rule rule) {
        String ruleDescription = rule != null ? rule.describe() : null;
        String threadName = Thread.currentThread().getName();
        // One lock for numbering and appending, so that the sequence is the position in the list
        RecordedEvaluation evaluation;
        synchronized (evaluations) {
            evaluation = new RecordedEvaluation(evaluations.size() + 1, request, outcome, response, error,
                    ruleDescription, threadName);
            evaluations.add(evaluation);
        }
        if (logger.isDebugEnabled()) {
            logger.debug("{}{}", Diagnostics.describe(evaluation),
                    ruleDescription != null ? "  [rule: " + ruleDescription + "]" : "");
        }
    }

    /**
     * The rules in declaration order, oldest first. Immutable snapshot.
     */
    public List<Rule> rules() {
        return List.copyOf(rules);
    }
}
