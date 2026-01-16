package com.bigacl.authz.core.pdp;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;

import java.util.List;

/**
 * Interface for Policy Decision Point (PDP) implementations.
 * A PDP evaluates authorization requests against policies and returns decisions.
 */
public interface PolicyDecisionPoint {

    /**
     * Evaluates a single authorization request.
     *
     * @param request The authorization request to evaluate
     * @return The authorization response (permit or deny)
     * @throws PolicyEvaluationException if the evaluation fails
     */
    AuthzResponse evaluate(AuthzRequest request);

    /**
     * Evaluates multiple authorization requests in batch.
     * Default implementation calls evaluate() for each request.
     *
     * @param requests The list of authorization requests to evaluate
     * @return The list of authorization responses in the same order as requests
     * @throws PolicyEvaluationException if any evaluation fails
     */
    default List<AuthzResponse> evaluateBatch(List<AuthzRequest> requests) {
        return requests.stream()
                .map(this::evaluate)
                .toList();
    }

    /**
     * Returns the type identifier for this PDP.
     *
     * @return The PDP type (e.g., "opa", "avp", "authzen")
     */
    String getType();

    /**
     * Checks if this PDP supports the given type.
     *
     * @param pdpType The PDP type to check
     * @return true if this PDP supports the type
     */
    default boolean supports(String pdpType) {
        return getType().equalsIgnoreCase(pdpType);
    }

    /**
     * Performs a health check on the PDP connection.
     *
     * @return true if the PDP is healthy and reachable
     */
    default boolean isHealthy() {
        return true;
    }
}
