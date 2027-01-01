package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.pdp.PolicyEvaluationException;
import com.bigacl.authz.test.RecordedEvaluation;
import com.bigacl.authz.test.RecordedEvaluation.Outcome;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Renders what the simulated PDP observed, for failure messages.
 */
final class Diagnostics {

    private static final int ORIGIN_WIDTH = "method".length();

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
        return count(count, "evaluation");
    }

    static String count(int count, String noun) {
        return count + " " + noun + (count == 1 ? "" : "s");
    }

    /**
     * A request in full, one line per part, for example:
     * <pre>
     *   #2  subject  = user/alice  {roles=[ROLE_USER]}
     *       action   = write
     *       resource = Document/doc-001
     *       context  = {http_method=PUT}
     *       thread   = main
     * </pre>
     * Properties and context are sorted by key, so that the text is stable.
     */
    static String requestBlock(String label, AuthzRequest request, String threadName) {
        String first = "  " + label + "  ";
        String next = "\n" + " ".repeat(first.length());
        String resource = request.resource().id() != null
                ? request.resource().type() + "/" + request.resource().id()
                : request.resource().type() + " (no id)";
        return first + "subject  = " + request.subject().type() + "/" + request.subject().id()
                + properties(request.subject().properties())
                + next + "action   = " + request.action().name()
                + next + "resource = " + resource + properties(request.resource().properties())
                + next + "context  = " + new TreeMap<>(request.context().values())
                + next + "thread   = " + threadName;
    }

    private static String properties(Map<String, Object> properties) {
        return properties.isEmpty() ? "" : "  " + new TreeMap<>(properties);
    }

    /**
     * Some rules of a test, newest first, numbered by their position among all its rules:
     * <pre>
     *   [3] fluent  action=read, resource=Document/doc-001 → PERMIT  (hits: 1)
     *               at DocumentTests.update(DocumentTests.java:48)
     *   [1] class   resource=Document                      → PERMIT  (hits: 0, lenient)
     *               &#64;WithMockPermission on DocumentTests
     * </pre>
     */
    static String ruleList(List<Rule> allRules, List<Rule> shown) {
        int numberWidth = ("[" + allRules.size() + "]").length();
        int criteriaWidth = shown.stream().mapToInt(rule -> rule.criteria().describe().length()).max().orElse(0);
        String siteIndent = "\n" + " ".repeat(2 + numberWidth + 1 + ORIGIN_WIDTH + 2);
        List<String> lines = new ArrayList<>();
        for (int i = allRules.size() - 1; i >= 0; i--) {
            Rule rule = allRules.get(i);
            if (!shown.contains(rule)) {
                continue;
            }
            String line = "  " + pad("[" + (i + 1) + "]", numberWidth) + " " + pad(rule.origin().label(), ORIGIN_WIDTH)
                    + "  " + pad(rule.criteria().describe(), criteriaWidth) + " → " + rule.answer().describe()
                    + "  (hits: " + rule.hits() + (rule.isLenient() ? ", lenient" : "") + ")";
            if (rule.declarationSite() != null) {
                line += siteIndent + (rule.origin() == RuleOrigin.FLUENT ? "at " : "") + rule.declarationSite();
            }
            lines.add(line);
        }
        return String.join("\n", lines);
    }

    /**
     * A line of test code declaring a rule that permits the request, for example
     * {@code authz.when().action("write").resource("Document", "doc-001").thenPermit();}.
     */
    static String suggestedRule(AuthzRequest request) {
        String resource = request.resource().id() != null
                ? literal(request.resource().type()) + ", " + literal(request.resource().id())
                : literal(request.resource().type());
        return "authz.when().action(" + literal(request.action().name()) + ").resource(" + resource + ").thenPermit();";
    }

    private static String literal(String value) {
        return '"' + value.replace("\\", "\\\\").replace("\"", "\\\"") + '"';
    }

    private static String pad(String text, int width) {
        return text + " ".repeat(Math.max(0, width - text.length()));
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
