package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;
import com.bigacl.authz.core.pdp.PolicyEvaluationException;
import com.bigacl.authz.core.pdp.PolicyEvaluationException.ErrorCode;

import java.util.Objects;
import java.util.function.Function;

/**
 * What a rule answers to a request it matches: a response, or an exception.
 */
public final class Answer {

    /**
     * The PDP type carried by simulated {@link PolicyEvaluationException}s.
     */
    public static final String PDP_TYPE = "mock";

    private final String description;
    private final Function<AuthzRequest, AuthzResponse> function;

    private Answer(String description, Function<AuthzRequest, AuthzResponse> function) {
        this.description = description;
        this.function = function;
    }

    public static Answer permit() {
        return new Answer("PERMIT", request -> AuthzResponse.permit());
    }

    public static Answer deny() {
        return new Answer("DENY", request -> AuthzResponse.deny());
    }

    public static Answer deny(String reason) {
        Objects.requireNonNull(reason, "reason must not be null");
        return new Answer("DENY (" + reason + ")", request -> AuthzResponse.denyWithReason(reason));
    }

    /**
     * A technical failure of the PDP, reported as a {@link PolicyEvaluationException}.
     */
    public static Answer error(ErrorCode code) {
        Objects.requireNonNull(code, "error code must not be null");
        return new Answer("ERROR " + code, request -> {
            throw new PolicyEvaluationException(PDP_TYPE, code, "Simulated PDP error: " + code);
        });
    }

    /**
     * Produces the response for the request, or throws the simulated failure.
     */
    public AuthzResponse apply(AuthzRequest request) {
        return function.apply(request);
    }

    public String describe() {
        return description;
    }

    @Override
    public String toString() {
        return description;
    }
}
