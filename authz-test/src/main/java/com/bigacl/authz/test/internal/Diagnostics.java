package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.pdp.PolicyEvaluationException;
import com.bigacl.authz.test.RecordedEvaluation;
import com.bigacl.authz.test.RecordedEvaluation.Outcome;

import java.util.List;

/**
 * Renders what the simulated PDP observed, for failure messages.
 */
final class Diagnostics {

    private Diagnostics() {
    }

    /**
     * The evaluations, one per line, under a heading.
     */
    static String recorded(List<RecordedEvaluation> evaluations) {
        if (evaluations.isEmpty()) {
            return "No evaluation was recorded during this test.";
        }
        return list("Recorded " + evaluations(evaluations.size()) + ":", evaluations);
    }

    static String list(String heading, List<RecordedEvaluation> evaluations) {
        StringBuilder text = new StringBuilder(heading);
        for (RecordedEvaluation evaluation : evaluations) {
            text.append("\n  ").append(describe(evaluation));
        }
        return text.toString();
    }

    /**
     * One evaluation on one line, for example
     * {@code #2  subject=user/alice, action=read, resource=Document/123 → DENY}.
     */
    static String describe(RecordedEvaluation evaluation) {
        return "#" + evaluation.sequence() + "  " + describe(evaluation.request())
                + " → " + describeOutcome(evaluation);
    }

    /**
     * One request on one line, for example
     * {@code subject=user/alice, action=read, resource=Document/123}.
     */
    static String describe(AuthzRequest request) {
        String resource = request.resource().id() != null
                ? request.resource().type() + "/" + request.resource().id()
                : request.resource().type() + " (no id)";
        return "subject=" + request.subject().type() + "/" + request.subject().id()
                + ", action=" + request.action().name()
                + ", resource=" + resource;
    }

    static String evaluations(int count) {
        return count + (count == 1 ? " evaluation" : " evaluations");
    }

    private static String describeOutcome(RecordedEvaluation evaluation) {
        if (evaluation.outcome() == Outcome.UNMATCHED) {
            return "DENY (no matching rule)";
        }
        if (evaluation.outcome() == Outcome.ERROR && evaluation.error() instanceof PolicyEvaluationException failure) {
            return "ERROR " + failure.getErrorCode();
        }
        return evaluation.outcome().name();
    }
}
