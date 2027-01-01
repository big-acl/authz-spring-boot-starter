package com.bigacl.authz.test;

import com.bigacl.authz.core.model.Action;
import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.Resource;
import com.bigacl.authz.core.model.Subject;
import com.bigacl.authz.test.internal.DefaultMockAuthz;
import com.bigacl.authz.test.internal.EndOfTestChecks;
import com.bigacl.authz.test.internal.MockAuthzState;
import com.bigacl.authz.test.internal.MockAuthzStateHolder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Outside the internal package on purpose: declaration sites are the first stack frame
 * outside it.
 */
class EndOfTestChecksTests {

    private static final AuthzRequest READ_DOC_1 = request("user", "alice", "read", "Document", "1");

    private static final AuthzRequest WRITE_DOC_2 = request("user", "bob", "write", "Document", "2");

    private final MockAuthzStateHolder holder = new MockAuthzStateHolder();

    private final MockAuthzState state = holder.begin();

    private final MockAuthz authz = new DefaultMockAuthz(holder);

    private final MockPolicyDecisionPoint pdp = new MockPolicyDecisionPoint(holder);

    @AfterEach
    void endTest() {
        holder.end();
    }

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

    @Test
    void unmatchedRequestsAreListed() {
        pdp.evaluate(READ_DOC_1);
        pdp.evaluate(WRITE_DOC_2);

        assertThat(EndOfTestChecks.run(state)).get().extracting(Throwable::getMessage).isEqualTo("""
                authz-test: 2 authorization requests matched no rule and were denied:
                  #1  subject=user/alice, action=read, resource=Document/1 → DENY (no matching rule)
                  #2  subject=user/bob, action=write, resource=Document/2 → DENY (no matching rule)
                Declare a rule for them, or switch the test to lenient mode with authz.lenient().""");
    }

    @Test
    void unusedRulesAreListedWithTheirDeclarationSite() {
        int line = currentLine(); authz.when().action("read").thenPermit(); authz.when().action("write").thenDeny();
        String site = "\n      at EndOfTestChecksTests.unusedRulesAreListedWithTheirDeclarationSite(EndOfTestChecksTests.java:"
                + line + ")";

        assertThat(EndOfTestChecks.run(state)).get().extracting(Throwable::getMessage).isEqualTo(
                "authz-test: 2 rules were never matched:"
                        + "\n  action=read → PERMIT" + site
                        + "\n  action=write → DENY" + site
                        + "\nCheck that the secured call goes through Spring method security,"
                        + " or mark these rules with .lenient().");
    }

    @Test
    void aMatchedRuleAndALenientRuleAreNotReported() {
        authz.when().action("read").thenPermit();
        authz.when().action("write").thenPermit().lenient();
        pdp.evaluate(READ_DOC_1);

        assertThat(EndOfTestChecks.run(state)).isEmpty();
    }

    @Test
    void aRuleHiddenByALaterOneIsReported() {
        authz.when().action("read").thenPermit();
        authz.permitAll();
        pdp.evaluate(READ_DOC_1);

        assertThat(EndOfTestChecks.run(state)).get().extracting(Throwable::getMessage).asString()
                .contains("1 rule was never matched:\n  action=read → PERMIT");
    }

    @Test
    void unfinishedChainsAreListedWithTheirLine() {
        int line = currentLine(); authz.when().action("read"); authz.verify();
        String site = " at EndOfTestChecksTests.unfinishedChainsAreListedWithTheirLine(EndOfTestChecksTests.java:"
                + line + ")";

        assertThat(EndOfTestChecks.run(state)).get().extracting(Throwable::getMessage).isEqualTo(
                "authz-test: 2 call chains have no terminal call and did nothing:"
                        + "\n  when()" + site
                        + "\n  verify()" + site
                        + "\nEnd a when() chain with thenPermit(), thenDeny()…"
                        + " and a verify() chain with once(), never()…");
    }

    @Test
    void lenientModeSkipsUnmatchedRequestsAndUnusedRulesOnly() {
        state.setStrictness(Strictness.LENIENT);
        authz.when().action("delete").thenPermit();
        pdp.evaluate(READ_DOC_1);

        assertThat(EndOfTestChecks.run(state)).isEmpty();

        authz.verify();

        assertThat(EndOfTestChecks.run(state)).get().extracting(Throwable::getMessage).asString()
                .startsWith("authz-test: 1 call chain has no terminal call and did nothing:");
    }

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

        assertThat(EndOfTestChecks.run(state)).get().extracting(Throwable::getMessage).isEqualTo("""
                authz-test: 1 authorization request could not be attributed to one test and was denied:
                  subject=user/alice, action=read, resource=Document/1  (thread worker-1)
                The evaluation ran on a thread that belongs to none of the tests running in parallel; \
                this test may not be the one that caused it.""");
    }

    @Test
    void severalFindingsAreReportedTogetherInAFixedOrder() {
        authz.when().action("delete").thenPermit();
        authz.verify();
        pdp.evaluate(READ_DOC_1);

        String message = EndOfTestChecks.run(state).orElseThrow().getMessage();

        assertThat(message).startsWith("authz-test: this test has several problems.\n\n1 authorization request matched no rule");
        assertThat(message.indexOf("matched no rule"))
                .isLessThan(message.indexOf("never matched"));
        assertThat(message.indexOf("never matched"))
                .isLessThan(message.indexOf("no terminal call"));
        assertThat(message.split("\n\n")).hasSize(4);
    }

    private static AuthzRequest request(String subjectType, String subjectId, String action,
            String resourceType, String resourceId) {
        return new AuthzRequest(new Subject(subjectType, subjectId), new Resource(resourceType, resourceId),
                new Action(action));
    }

    private static int currentLine() {
        return StackWalker.getInstance().walk(frames -> frames.skip(1).findFirst().orElseThrow().getLineNumber());
    }
}
