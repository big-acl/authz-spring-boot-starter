package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.AuthzRequest;

import java.util.List;
import java.util.ListIterator;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * The rules of one test.
 * <p>
 * Safe for concurrent use: a test may declare rules on its own thread while requests are
 * evaluated on others.
 */
public final class MockAuthzState {

    private final List<Rule> rules = new CopyOnWriteArrayList<>();

    /**
     * Adds a rule. It takes precedence over the rules declared before it.
     */
    public void addRule(Rule rule) {
        rules.add(Objects.requireNonNull(rule, "rule must not be null"));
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
     * The rules in declaration order, oldest first. Immutable snapshot.
     */
    public List<Rule> rules() {
        return List.copyOf(rules);
    }
}
