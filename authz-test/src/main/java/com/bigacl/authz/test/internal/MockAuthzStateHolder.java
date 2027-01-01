package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Decides which test a call belongs to.
 * <p>
 * The state of a test is bound to the thread that runs it, like the security context set up
 * by Spring Security Test. A call made on that thread always resolves to that test. A call
 * made on another thread (real HTTP port, {@code @Async}, executors) resolves to the running
 * test when there is exactly one; when several tests run in parallel it cannot be attributed
 * and is reported instead of being silently given to the wrong test.
 * <p>
 * A plain {@link ThreadLocal} is used, not an inheritable one: pooled threads must not retain
 * the state of a finished test.
 */
public final class MockAuthzStateHolder {

    static final String NO_ACTIVE_TEST_REASON = "authz-test: no test is active";

    static final String AMBIGUOUS_REASON =
            "authz-test: the request cannot be attributed to one of the tests running in parallel";

    private static final Logger logger = LoggerFactory.getLogger(MockAuthzStateHolder.class);

    private final ThreadLocal<MockAuthzState> bound = new ThreadLocal<>();

    /** The states of the tests in progress. MockAuthzState has identity semantics. */
    private final Set<MockAuthzState> active = ConcurrentHashMap.newKeySet();

    /**
     * Starts a test: creates its state and binds it to the current thread.
     *
     * @throws IllegalStateException if a test is already in progress on this thread
     */
    public MockAuthzState begin() {
        if (boundState() != null) {
            throw new IllegalStateException("authz-test: a test is already active on this thread");
        }
        MockAuthzState state = new MockAuthzState();
        active.add(state);
        bound.set(state);
        return state;
    }

    /**
     * Ends the test in progress on the current thread: its state is unbound and will not be
     * resolved any more, from any thread.
     *
     * @return the state of the test that ended, or {@code null} if none was in progress
     */
    public MockAuthzState end() {
        MockAuthzState state = boundState();
        bound.remove();
        if (state != null) {
            active.remove(state);
        }
        return state;
    }

    /**
     * Evaluates a request on behalf of the test the calling thread belongs to.
     * <p>
     * When the request cannot be attributed to a test, it is denied: never permitted.
     */
    public AuthzResponse evaluate(AuthzRequest request) {
        MockAuthzState state = boundState();
        if (state == null) {
            List<MockAuthzState> running = List.copyOf(active);
            if (running.isEmpty()) {
                logger.warn("Denying an authorization request received while no test is active"
                                + " (subject={}/{}, action={}, resource={}/{}, thread={})",
                        request.subject().type(), request.subject().id(), request.action().name(),
                        request.resource().type(), request.resource().id(), Thread.currentThread().getName());
                return AuthzResponse.deny(Map.of("reason", NO_ACTIVE_TEST_REASON));
            }
            if (running.size() > 1) {
                String threadName = Thread.currentThread().getName();
                running.forEach(each -> each.recordUnattributedRequest(request, threadName));
                return AuthzResponse.deny(Map.of("reason", AMBIGUOUS_REASON));
            }
            state = running.get(0);
        }
        return state.evaluate(request);
    }

    /**
     * The state of the test the calling thread belongs to, for declaring rules or verifying.
     *
     * @param operation the call being made, for the error message, for example {@code when()}
     * @throws IllegalStateException if the call cannot be attributed to a test
     */
    public MockAuthzState requireState(String operation) {
        MockAuthzState state = boundState();
        if (state != null) {
            return state;
        }
        List<MockAuthzState> running = List.copyOf(active);
        if (running.size() == 1) {
            return running.get(0);
        }
        if (running.isEmpty()) {
            throw new IllegalStateException("authz-test: " + operation + " was called while no test is active."
                    + " Rules and verifications belong to one test: write them in a test method or in a"
                    + " @BeforeEach method, not in @BeforeAll, a static initialiser or a constructor.");
        }
        throw new IllegalStateException("authz-test: " + operation + " was called on thread '"
                + Thread.currentThread().getName() + "', which belongs to none of the " + running.size()
                + " tests running in parallel. Call it from the thread that runs the test.");
    }

    /**
     * The state bound to the current thread, if its test is still in progress.
     */
    private MockAuthzState boundState() {
        MockAuthzState state = bound.get();
        if (state != null && !active.contains(state)) {
            // The test has ended: never hand its state out again
            bound.remove();
            return null;
        }
        return state;
    }
}
