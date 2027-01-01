package com.bigacl.authz.test;

import com.bigacl.authz.core.model.Action;
import com.bigacl.authz.core.model.AuthzContext;
import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.Resource;
import com.bigacl.authz.core.model.Subject;
import com.bigacl.authz.test.internal.Answer;
import com.bigacl.authz.test.internal.DefaultMockAuthz;
import com.bigacl.authz.test.internal.EndOfTestChecks;
import com.bigacl.authz.test.internal.MockAuthzState;
import com.bigacl.authz.test.internal.MockAuthzStateHolder;
import com.bigacl.authz.test.internal.RequestCriteria;
import com.bigacl.authz.test.internal.Rule;
import com.bigacl.authz.test.internal.RuleOrigin;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The messages are part of the contract of the module: their full text is asserted.
 * <p>
 * Outside the internal package on purpose: declaration sites are the first stack frame
 * outside it.
 */
class EndOfTestChecksTests {

    private static final String HERE = "EndOfTestChecksTests.java:";

    private static final AuthzRequest READ_DOC_1 = request("alice", "read", "Document", "1");

    private static final AuthzRequest WRITE_DOC_2 = request("bob", "write", "Document", "2");

    private final MockAuthzStateHolder holder = new MockAuthzStateHolder();

    private final MockAuthzState state = holder.begin();

    private final MockAuthz authz = new DefaultMockAuthz(holder);

    private final MockPolicyDecisionPoint pdp = new MockPolicyDecisionPoint(holder);

    @AfterEach
    void endTest() {
        holder.end();
    }

    // --- no finding

    @Test
    void aTestWhereEverythingAgreesHasNoFinding() {
        authz.when().action("read").thenPermit();
        pdp.evaluate(READ_DOC_1);
        authz.verify().action("read").once();

        assertThat(EndOfTestChecks.run(state)).isEmpty();
    }

    @Test
    void aTestWithNoRuleAndNoRequestHasNoFinding() {
        assertThat(EndOfTestChecks.run(state)).isEmpty();
    }

    // --- unmatched requests

    @Test
    void anUnmatchedRequestIsPrintedInFullWithTheRulesTheClosestOneAndASuggestion() {
        state.addRule(new Rule(RequestCriteria.any().resource("Document").action("read"), Answer.permit(), true,
                RuleOrigin.CLASS_ANNOTATION, "@WithMockPermission on DocumentTests"));
        authz.when().action("delete").thenDeny("never").lenient();
        int line = currentLine(); authz.when().action("read").resource("Document", "doc-001").thenPermit();
        pdp.evaluate(request("alice", "read", "Document", "doc-001"));
        pdp.evaluate(new AuthzRequest(
                new Subject("user", "alice", Map.of("roles", List.of("ROLE_USER"))),
                new Resource("Document", "doc-001", Map.of("owner_id", "bob", "classification", "internal")),
                new Action("write"),
                AuthzContext.of(Map.of("request_uri", "/api/documents/doc-001", "http_method", "PUT"))));

        assertThat(messageOf(state)).isEqualTo("""
                authz-test: 1 authorization request matched no rule.

                  #2  subject  = user/alice  {roles=[ROLE_USER]}
                      action   = write
                      resource = Document/doc-001  {classification=internal, owner_id=bob}
                      context  = {http_method=PUT, request_uri=/api/documents/doc-001}
                      thread   = %s

                Rules active in this test (newest first):
                  [3] fluent  action=read, resource=Document/doc-001 → PERMIT  (hits: 1)
                              at EndOfTestChecksTests.anUnmatchedRequestIsPrintedInFullWithTheRulesTheClosestOneAndASuggestion(%s%d)
                  [2] fluent  action=delete                          → DENY (never)  (hits: 0, lenient)
                              at EndOfTestChecksTests.anUnmatchedRequestIsPrintedInFullWithTheRulesTheClosestOneAndASuggestion(%s%d)
                  [1] class   action=read, resource=Document         → PERMIT  (hits: 0, lenient)
                              @WithMockPermission on DocumentTests

                Closest rule: [3] — differs on: action (expected "read", was "write").

                The request was DENIED. Add a rule for it, e.g.
                  authz.when().action("write").resource("Document", "doc-001").thenPermit();
                or switch this test to lenient mode with authz.lenient().""".formatted(
                Thread.currentThread().getName(), HERE, line, HERE, line - 1));
    }

    @Test
    void severalUnmatchedRequestsEachHaveTheirClosestRuleAndSuggestion() {
        authz.when().action("read").resource("Document", "9").thenPermit().lenient();
        pdp.evaluate(READ_DOC_1);
        pdp.evaluate(request("bob", "create", "Invoice", null));
        pdp.evaluate(READ_DOC_1);

        String message = messageOf(state);

        assertThat(message).startsWith("authz-test: 3 authorization requests matched no rule.\n\n  #1  subject  = user/alice\n");
        assertThat(message).contains("""
                  #2  subject  = user/bob
                      action   = create
                      resource = Invoice (no id)
                      context  = {}
                """);
        assertThat(message).endsWith("""

                Closest rule for #1: [1] — differs on: resource id (expected "9", was "1").
                Closest rule for #3: [1] — differs on: resource id (expected "9", was "1").

                The requests were DENIED. Add a rule for each of them, e.g.
                  authz.when().action("read").resource("Document", "1").thenPermit();
                  authz.when().action("create").resource("Invoice").thenPermit();
                or switch this test to lenient mode with authz.lenient().""");
    }

    @Test
    void theClosestRuleIsTheOneSatisfyingTheMostCriteriaAndTheNewestOnATie() {
        authz.when().action("read").resource("Invoice").thenPermit().lenient();
        authz.when().subject("user", "alice").action("read").resource("Document", "9").thenPermit().lenient();
        authz.when().subject("bob").action("read").thenPermit().lenient();
        authz.when().action("read").resource("Order").thenPermit().lenient();
        pdp.evaluate(READ_DOC_1);

        assertThat(messageOf(state))
                .contains("\n\nClosest rule: [2] — differs on: resource id (expected \"9\", was \"1\").\n\n");

        pdp.evaluate(new AuthzRequest(new Subject("service", "carol"), new Resource("Shipment", "1"),
                new Action("read")));

        assertThat(messageOf(state)).contains("\nClosest rule for #2: [4] — differs on: "
                + "resource type (expected \"Order\", was \"Shipment\").\n");
    }

    @Test
    void thereIsNoClosestRuleWhenNoRuleSharesACriterionOrWhenThereIsNoRule() {
        pdp.evaluate(READ_DOC_1);

        assertThat(messageOf(state)).isEqualTo("""
                authz-test: 1 authorization request matched no rule.

                  #1  subject  = user/alice
                      action   = read
                      resource = Document/1
                      context  = {}
                      thread   = %s

                No rule is active in this test.

                The request was DENIED. Add a rule for it, e.g.
                  authz.when().action("read").resource("Document", "1").thenPermit();
                or switch this test to lenient mode with authz.lenient().""".formatted(Thread.currentThread().getName()));

        authz.when().action("delete").resource("Invoice").thenDeny().lenient();

        assertThat(messageOf(state)).contains("Rules active in this test").doesNotContain("Closest rule");
    }

    @Test
    void theSuggestedRuleMatchesTheRequestAndEscapesItsValues() {
        AuthzRequest quoted = request("alice", "re\"ad", "Docu\\ment", null);
        pdp.evaluate(quoted);

        assertThat(messageOf(state)).contains("""
                  authz.when().action("re\\"ad").resource("Docu\\\\ment").thenPermit();
                """);
        // what the suggestions stand for
        assertThat(RequestCriteria.any().action("re\"ad").resource("Docu\\ment").matches(quoted)).isTrue();
        assertThat(RequestCriteria.any().action("read").resource("Document", "1").matches(READ_DOC_1)).isTrue();
    }

    // --- unused rules

    @Test
    void anUnusedRuleWithNoRequestAtAllListsTheLikelyCauses() {
        state.addRule(new Rule(RequestCriteria.any().action("read").resource("Document", "123"), Answer.permit(), false,
                RuleOrigin.METHOD_ANNOTATION, "@WithMockPermission on DocumentTests#shouldReadDocument"));

        assertThat(messageOf(state)).isEqualTo("""
                authz-test: 1 rule was never matched.

                  [1] method  action=read, resource=Document/123 → PERMIT  (hits: 0)
                              @WithMockPermission on DocumentTests#shouldReadDocument

                No authorization request was evaluated during this test.
                Likely causes:
                  - method security is not enabled in this test context (@EnableMethodSecurity not imported);
                  - the secured bean is not a Spring proxy, or the method was called through `this`;
                  - the call was rejected before reaching the PDP (no authentication, null target).
                If the rule is an intentional default, declare it at class level or mark it lenient.""");
    }

    @Test
    void unusedRulesWithRequestsListThemAndTheClosestOne() {
        int line = currentLine(); authz.when().action("read").resource("Document", "9").thenPermit(); authz.when().action("write").thenPermit(); authz.when().resource("Invoice").thenDeny();
        authz.when().action("read").resource("Document", "1").thenPermit();
        pdp.evaluate(READ_DOC_1);
        pdp.evaluate(WRITE_DOC_2);
        String site = "\n              at EndOfTestChecksTests.unusedRulesWithRequestsListThemAndTheClosestOne(" + HERE + line + ")";

        assertThat(messageOf(state)).isEqualTo(
                "authz-test: 2 rules were never matched.\n"
                        + "\n  [3] fluent  resource=Invoice                 → DENY  (hits: 0)" + site
                        + "\n  [1] fluent  action=read, resource=Document/9 → PERMIT  (hits: 0)" + site
                        + "\n"
                        + "\nRequests evaluated during this test:"
                        + "\n  #1  subject=user/alice, action=read, resource=Document/1 → PERMIT"
                        + "\n  #2  subject=user/bob, action=write, resource=Document/2 → PERMIT"
                        + "\n"
                        + "\nClosest request to [1]: #1 — differs on: resource id (expected \"9\", was \"1\")."
                        + "\nIf a rule is an intentional default, declare it at class level or mark it lenient.");
    }

    @Test
    void aRuleHiddenByALaterOneIsExplained() {
        authz.when().action("read").thenPermit();
        authz.denyAll();
        pdp.evaluate(READ_DOC_1);

        assertThat(messageOf(state)).startsWith("authz-test: 1 rule was never matched.\n\n  [1] fluent  action=read → PERMIT  (hits: 0)\n")
                .contains("\nClosest request to [1]: #1 — it matches, but a rule declared later answered: any request → DENY.\n");
    }

    @Test
    void aMatchedRuleAndALenientRuleAreNotReported() {
        authz.when().action("read").thenPermit();
        authz.when().action("write").thenPermit().lenient();
        pdp.evaluate(READ_DOC_1);

        assertThat(EndOfTestChecks.run(state)).isEmpty();
    }

    // --- unfinished chains

    @Test
    void unfinishedChainsAreListedWithTheirLineAndTheTerminalsAvailable() {
        int line = currentLine(); authz.when().action("read"); authz.verify();
        String site = " at EndOfTestChecksTests.unfinishedChainsAreListedWithTheirLineAndTheTerminalsAvailable("
                + HERE + line + ")";

        assertThat(messageOf(state)).isEqualTo(
                "authz-test: 2 call chains have no terminal call and did nothing.\n"
                        + "\n  when()" + site
                        + "\n  verify()" + site
                        + "\n"
                        + "\nA when() chain must end with thenPermit(), thenDeny(), thenError(), thenUnavailable()"
                        + " or thenTimeout()."
                        + "\nA verify() chain must end with once(), times(), never(), atLeastOnce() or failed().");
    }

    @Test
    void onlyTheTerminalsOfTheUnfinishedKindAreListed() {
        authz.verify().action("read");

        assertThat(messageOf(state))
                .startsWith("authz-test: 1 call chain has no terminal call and did nothing.\n\n  verify() at ")
                .endsWith("\n\nA verify() chain must end with once(), times(), never(), atLeastOnce() or failed().")
                .doesNotContain("thenPermit");
    }

    // --- lenient mode

    @Test
    void lenientModeSkipsUnmatchedRequestsAndUnusedRulesOnly() {
        state.setStrictness(Strictness.LENIENT);
        authz.when().action("delete").thenPermit();
        pdp.evaluate(READ_DOC_1);

        assertThat(EndOfTestChecks.run(state)).isEmpty();

        authz.verify();

        assertThat(messageOf(state)).startsWith("authz-test: 1 call chain has no terminal call and did nothing.");
    }

    // --- unattributed requests

    @Test
    void aRequestThatCouldNotBeAttributedIsReportedEvenInLenientMode() throws Exception {
        state.setStrictness(Strictness.LENIENT);
        CountDownLatch otherTestStarted = new CountDownLatch(1);
        CountDownLatch finish = new CountDownLatch(1);
        Thread otherTest = new Thread(() -> {
            holder.begin();
            otherTestStarted.countDown();
            try {
                finish.await(30, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                // ends the other test
            } finally {
                holder.end();
            }
        });
        otherTest.start();
        assertThat(otherTestStarted.await(10, TimeUnit.SECONDS)).isTrue();
        Thread worker = new Thread(() -> pdp.evaluate(READ_DOC_1), "worker-1");
        worker.start();
        worker.join(10_000);
        finish.countDown();
        otherTest.join(10_000);

        assertThat(messageOf(state)).isEqualTo("""
                authz-test: 1 authorization request could not be attributed to one test.

                  -  subject  = user/alice
                     action   = read
                     resource = Document/1
                     context  = {}
                     thread   = worker-1

                It was evaluated on a thread that belongs to none of the tests running in parallel, and was DENIED.
                This test may not be the one that caused it. To avoid this, run the test class on a single thread
                (@Execution(SAME_THREAD) and @Isolated), or keep it out of parallel execution.""");
    }

    // --- aggregation

    @Test
    void severalFindingsAreNumberedSectionsOfOneErrorInAFixedOrder() {
        authz.when().action("delete").thenPermit();
        authz.verify();
        pdp.evaluate(READ_DOC_1);

        String message = messageOf(state);

        assertThat(message).startsWith("""
                authz-test: 3 checks failed at the end of this test.

                1) 1 authorization request matched no rule.
                """);
        assertThat(message).contains("\n\n2) 1 rule was never matched.\n");
        assertThat(message).contains("\n\n3) 1 call chain has no terminal call and did nothing.\n");
        assertThat(message.indexOf("\n\n1) ")).isLessThan(message.indexOf("\n\n2) "));
        assertThat(message.indexOf("\n\n2) ")).isLessThan(message.indexOf("\n\n3) "));
    }

    // --- helpers

    private static String messageOf(MockAuthzState state) {
        return EndOfTestChecks.run(state).orElseThrow().getMessage();
    }

    private static AuthzRequest request(String subjectId, String action, String resourceType, String resourceId) {
        return new AuthzRequest(new Subject("user", subjectId), new Resource(resourceType, resourceId),
                new Action(action));
    }

    private static int currentLine() {
        return StackWalker.getInstance().walk(frames -> frames.skip(1).findFirst().orElseThrow().getLineNumber());
    }
}
