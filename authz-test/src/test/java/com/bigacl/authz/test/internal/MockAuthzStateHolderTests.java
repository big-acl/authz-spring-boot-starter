package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;
import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.MockPolicyDecisionPoint;
import com.bigacl.authz.test.RecordedEvaluation;
import com.bigacl.authz.test.RecordedEvaluation.Outcome;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static com.bigacl.authz.test.internal.RequestCriteriaTests.request;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

@ExtendWith(OutputCaptureExtension.class)
class MockAuthzStateHolderTests {

    private static final AuthzRequest READ_DOC_1 = request("user", "alice", "read", "Document", "1");

    private final MockAuthzStateHolder holder = new MockAuthzStateHolder();

    private final MockPolicyDecisionPoint pdp = new MockPolicyDecisionPoint(holder);

    private final MockAuthz authz = new DefaultMockAuthz(holder);

    private final ExecutorService otherThreads = Executors.newCachedThreadPool();

    @AfterEach
    void cleanUp() {
        holder.end();
        otherThreads.shutdownNow();
    }

    // --- rule 1: a state is bound to the calling thread

    @Test
    void callsOnTheTestThreadResolveToItsState() {
        MockAuthzState state = holder.begin();

        authz.permitAll();

        assertThat(pdp.evaluate(READ_DOC_1).isPermit()).isTrue();
        assertThat(holder.requireState("when()")).isSameAs(state);
        assertThat(state.evaluations()).hasSize(1);
    }

    @Test
    void twoTestsRunningConcurrentlyDoNotSeeEachOther() throws Exception {
        int evaluations = 500;
        CyclicBarrier bothStarted = new CyclicBarrier(2);
        Callable<MockAuthzState> permittingTest = () -> runTest(bothStarted, evaluations, true);
        Callable<MockAuthzState> denyingTest = () -> runTest(bothStarted, evaluations, false);

        Future<MockAuthzState> permitting = otherThreads.submit(permittingTest);
        Future<MockAuthzState> denying = otherThreads.submit(denyingTest);

        assertThat(permitting.get(30, TimeUnit.SECONDS).evaluations())
                .hasSize(evaluations).allMatch(evaluation -> evaluation.outcome() == Outcome.PERMIT);
        assertThat(denying.get(30, TimeUnit.SECONDS).evaluations())
                .hasSize(evaluations).allMatch(evaluation -> evaluation.outcome() == Outcome.DENY);
    }

    /**
     * What a test does on its own thread: contradictory rules for the same request.
     */
    private MockAuthzState runTest(CyclicBarrier bothStarted, int evaluations, boolean permit) throws Exception {
        MockAuthzState state = holder.begin();
        try {
            if (permit) {
                authz.permitAll();
            } else {
                authz.denyAll();
            }
            bothStarted.await(10, TimeUnit.SECONDS);
            for (int i = 0; i < evaluations; i++) {
                assertThat(pdp.evaluate(READ_DOC_1).isPermit()).isEqualTo(permit);
            }
            assertThat(authz.evaluations()).hasSize(evaluations);
            return state;
        } finally {
            holder.end();
        }
    }

    // --- rule 2: no state bound to the thread, exactly one test active

    @Test
    void withOneActiveTestACallFromAnotherThreadBelongsToIt() throws Exception {
        MockAuthzState state = holder.begin();
        authz.permitAll();

        AuthzResponse response = onAnotherThread(() -> pdp.evaluate(READ_DOC_1));

        assertThat(response.isPermit()).isTrue();
        assertThat(state.evaluations()).singleElement().satisfies(evaluation -> {
            assertThat(evaluation.outcome()).isEqualTo(Outcome.PERMIT);
            assertThat(evaluation.threadName()).isNotEqualTo(Thread.currentThread().getName());
        });
    }

    @Test
    void withOneActiveTestRulesAndVerificationsCanBeWrittenFromAnotherThread() throws Exception {
        MockAuthzState state = holder.begin();

        onAnotherThread(() -> authz.when().action("read").thenDeny());
        pdp.evaluate(READ_DOC_1);
        onAnotherThread(() -> {
            authz.verify().action("read").once();
            return null;
        });

        assertThat(state.rules()).hasSize(1);
        assertThat(state.evaluations()).singleElement()
                .extracting(RecordedEvaluation::outcome).isEqualTo(Outcome.DENY);
    }

    // --- rule 3: no state bound to the thread, several tests active

    @Test
    void withSeveralActiveTestsACallFromAnotherThreadIsDeniedAndReportedToAll() throws Exception {
        MockAuthzState first = holder.begin();
        authz.permitAll();
        try (OtherTest other = startAnotherTest()) {

            AuthzResponse response = onAnotherThread(() -> pdp.evaluate(READ_DOC_1));

            assertThat(response.isDeny()).isTrue();
            assertThat(response.getReason()).isEqualTo(MockAuthzStateHolder.AMBIGUOUS_REASON);
            for (MockAuthzState state : new MockAuthzState[] {first, other.state}) {
                assertThat(state.evaluations()).isEmpty();
                assertThat(state.unattributedRequests()).singleElement().satisfies(unattributed -> {
                    assertThat(unattributed.request()).isSameAs(READ_DOC_1);
                    assertThat(unattributed.threadName()).isNotEqualTo(Thread.currentThread().getName());
                });
            }
        }
    }

    @Test
    void withSeveralActiveTestsRulesAndVerificationsFromAnotherThreadAreRejected() throws Exception {
        holder.begin();
        try (OtherTest other = startAnotherTest()) {

            IllegalStateException whenFailure = onAnotherThread(() -> failureOf(authz::when));
            IllegalStateException verifyFailure = onAnotherThread(() -> failureOf(authz::verify));

            assertThat(whenFailure).hasMessageContaining("when() was called on thread")
                    .hasMessageContaining("none of the 2 tests running in parallel");
            assertThat(verifyFailure).hasMessageContaining("verify() was called on thread");
        }
    }

    @Test
    void withSeveralActiveTestsCallsOnATestThreadStillResolveToItsOwnState() throws Exception {
        MockAuthzState first = holder.begin();
        authz.permitAll();
        try (OtherTest other = startAnotherTest()) {

            assertThat(pdp.evaluate(READ_DOC_1).isPermit()).isTrue();

            assertThat(first.evaluations()).hasSize(1);
            assertThat(other.state.evaluations()).isEmpty();
            assertThat(first.unattributedRequests()).isEmpty();
        }
    }

    // --- rule 4: no test active

    @Test
    void withNoActiveTestAnEvaluationIsDeniedAndLogged(CapturedOutput output) {
        AuthzResponse response = pdp.evaluate(READ_DOC_1);

        assertThat(response.isDeny()).isTrue();
        assertThat(response.getReason()).isEqualTo(MockAuthzStateHolder.NO_ACTIVE_TEST_REASON);
        assertThat(output).contains("WARN")
                .contains("Denying an authorization request received while no test is active")
                .contains("subject=user/alice, action=read, resource=Document/1");
    }

    @Test
    void withNoActiveTestRulesAndVerificationsAreRejected() {
        assertThatIllegalStateException().isThrownBy(authz::when)
                .withMessageContaining("when() was called while no test is active")
                .withMessageContaining("in a test method or in a @BeforeEach method");
        assertThatIllegalStateException().isThrownBy(authz::verify)
                .withMessageContaining("verify() was called while no test is active");
        assertThatIllegalStateException().isThrownBy(authz::requests);
        assertThatIllegalStateException().isThrownBy(authz::evaluations);
        assertThatIllegalStateException().isThrownBy(authz::verifyNoInteractions);
        assertThatIllegalStateException().isThrownBy(authz::verifyNoMoreInteractions);
    }

    // --- lifecycle

    @Test
    void endUnbindsTheStateAndReturnsIt() {
        MockAuthzState state = holder.begin();

        assertThat(holder.end()).isSameAs(state);

        assertThatIllegalStateException().isThrownBy(() -> holder.requireState("when()"));
        assertThat(holder.end()).isNull();
    }

    @Test
    void theStateIsUnboundWhenTheTestFailed() {
        try {
            holder.begin();
            throw new AssertionError("the test fails");
        } catch (AssertionError failure) {
            // what a lifecycle does in its finally block
            holder.end();
        }

        assertThatIllegalStateException().isThrownBy(() -> holder.requireState("when()"));
    }

    @Test
    void aTestCannotBeginTwiceOnTheSameThread() {
        holder.begin();

        assertThatIllegalStateException().isThrownBy(holder::begin)
                .withMessageContaining("already active on this thread");
    }

    @Test
    void aNewTestCanBeginAfterThePreviousOneEnded() {
        MockAuthzState first = holder.begin();
        authz.permitAll();
        holder.end();

        MockAuthzState second = holder.begin();

        assertThat(second).isNotSameAs(first);
        assertThat(second.rules()).isEmpty();
        assertThat(pdp.evaluate(READ_DOC_1).isDeny()).isTrue();
        assertThat(first.evaluations()).isEmpty();
    }

    @Test
    void anEndedStateIsNeverReturnedToAThreadStartedDuringTheTest() throws Exception {
        MockAuthzState state = holder.begin();
        authz.permitAll();
        CountDownLatch testEnded = new CountDownLatch(1);
        Future<AuthzResponse> lateEvaluation = otherThreads.submit(() -> {
            // resolves to the running test while it lasts
            assertThat(pdp.evaluate(READ_DOC_1).isPermit()).isTrue();
            testEnded.await(10, TimeUnit.SECONDS);
            return pdp.evaluate(READ_DOC_1);
        });
        while (state.evaluations().isEmpty()) {
            Thread.onSpinWait();
        }

        holder.end();
        testEnded.countDown();

        assertThat(lateEvaluation.get(10, TimeUnit.SECONDS).getReason())
                .isEqualTo(MockAuthzStateHolder.NO_ACTIVE_TEST_REASON);
        assertThat(state.evaluations()).hasSize(1);
    }

    // --- helpers

    private <T> T onAnotherThread(Callable<T> call) throws Exception {
        return otherThreads.submit(call).get(10, TimeUnit.SECONDS);
    }

    private static IllegalStateException failureOf(Runnable call) {
        try {
            call.run();
        } catch (IllegalStateException expected) {
            return expected;
        }
        throw new AssertionError("expected an IllegalStateException");
    }

    /**
     * A second test in progress on its own thread, until closed.
     */
    private OtherTest startAnotherTest() throws Exception {
        CountDownLatch finish = new CountDownLatch(1);
        CountDownLatch started = new CountDownLatch(1);
        MockAuthzState[] state = new MockAuthzState[1];
        Future<?> thread = otherThreads.submit(() -> {
            state[0] = holder.begin();
            started.countDown();
            try {
                finish.await(30, TimeUnit.SECONDS);
            } finally {
                holder.end();
            }
            return null;
        });
        assertThat(started.await(10, TimeUnit.SECONDS)).isTrue();
        return new OtherTest(state[0], finish, thread);
    }

    private record OtherTest(MockAuthzState state, CountDownLatch finish, Future<?> thread) implements AutoCloseable {

        @Override
        public void close() throws Exception {
            finish.countDown();
            thread.get(10, TimeUnit.SECONDS);
        }
    }
}
