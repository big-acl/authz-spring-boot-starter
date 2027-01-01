package com.bigacl.authz.test;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;

/**
 * One authorization request received by the simulated PDP, and what became of it.
 *
 * @param sequence    1-based arrival order within the test
 * @param request     the request built by the PEP
 * @param outcome     how the request was answered
 * @param response    the response returned to the PEP; {@code null} when the outcome is {@link Outcome#ERROR}
 * @param error       the simulated failure; {@code null} unless the outcome is {@link Outcome#ERROR}
 * @param matchedRule a description of the rule that answered; {@code null} when the outcome is {@link Outcome#UNMATCHED}
 * @param threadName  the name of the thread on which the request was evaluated
 */
public record RecordedEvaluation(
        int sequence,
        AuthzRequest request,
        Outcome outcome,
        AuthzResponse response,
        RuntimeException error,
        String matchedRule,
        String threadName
) {

    /**
     * How a request was answered.
     */
    public enum Outcome {

        /** A rule permitted the request. */
        PERMIT,

        /** A rule denied the request. */
        DENY,

        /** A rule simulated a technical failure of the PDP. */
        ERROR,

        /** No rule matched: the request was denied. */
        UNMATCHED
    }
}
