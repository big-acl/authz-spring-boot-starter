package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.AuthzRequest;

import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * One simulated decision: the requests it applies to and what it answers.
 * <p>
 * Immutable apart from its hit counter and its lenient flag, both safe for concurrent use.
 */
public final class Rule {

    private final RequestCriteria criteria;
    private final Answer answer;
    private volatile boolean lenient;
    private final RuleOrigin origin;
    private final String declarationSite;
    private final AtomicInteger hits = new AtomicInteger();

    /**
     * @param lenient         whether the rule may legitimately never be matched
     * @param declarationSite where the rule was declared, for diagnostics; may be {@code null}
     */
    public Rule(RequestCriteria criteria, Answer answer, boolean lenient, RuleOrigin origin, String declarationSite) {
        this.criteria = Objects.requireNonNull(criteria, "criteria must not be null");
        this.answer = Objects.requireNonNull(answer, "answer must not be null");
        this.lenient = lenient;
        this.origin = Objects.requireNonNull(origin, "origin must not be null");
        this.declarationSite = declarationSite;
    }

    public boolean matches(AuthzRequest request) {
        return criteria.matches(request);
    }

    public RequestCriteria criteria() {
        return criteria;
    }

    public Answer answer() {
        return answer;
    }

    public boolean isLenient() {
        return lenient;
    }

    public RuleOrigin origin() {
        return origin;
    }

    public String declarationSite() {
        return declarationSite;
    }

    /**
     * The number of requests this rule has answered.
     */
    public int hits() {
        return hits.get();
    }

    void markLenient() {
        this.lenient = true;
    }

    void recordHit() {
        hits.incrementAndGet();
    }

    /**
     * A readable form of the rule, for example {@code action=read, resource=Document/123 → PERMIT}.
     */
    public String describe() {
        return criteria.describe() + " → " + answer.describe();
    }

    @Override
    public String toString() {
        return describe();
    }
}
