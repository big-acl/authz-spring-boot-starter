package com.bigacl.authz.pdp.opa;

import com.bigacl.authz.autoconfigure.AuthzProperties;
import com.bigacl.authz.core.model.*;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.core.pdp.PolicyEvaluationException;
import com.fasterxml.jackson.annotation.JsonProperty;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

/**
 * Policy Decision Point implementation for Open Policy Agent (OPA).
 *
 * @see <a href="https://www.openpolicyagent.org/docs/latest/rest-api/">OPA REST API</a>
 */
public class OpaPolicyDecisionPoint implements PolicyDecisionPoint {

    private static final Logger logger = LoggerFactory.getLogger(OpaPolicyDecisionPoint.class);
    private static final String PDP_TYPE = "opa";

    private final WebClient webClient;
    private final String policyPath;
    private final Duration timeout;

    public OpaPolicyDecisionPoint(AuthzProperties.OpaProperties properties) {
        this.policyPath = properties.getPolicyPath();
        this.timeout = properties.getTimeout();

        WebClient.Builder builder = WebClient.builder()
                .baseUrl(properties.getUrl())
                .defaultHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                .defaultHeader(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE);

        if (properties.getAuthToken() != null && !properties.getAuthToken().isBlank()) {
            builder.defaultHeader(HttpHeaders.AUTHORIZATION, "Bearer " + properties.getAuthToken());
        }

        this.webClient = builder.build();

        logger.info("Initialized OPA PDP with url: {}, policyPath: {}", properties.getUrl(), policyPath);
    }

    /**
     * Constructor for testing with custom WebClient.
     */
    OpaPolicyDecisionPoint(WebClient webClient, String policyPath, Duration timeout) {
        this.webClient = webClient;
        this.policyPath = policyPath;
        this.timeout = timeout;
    }

    @Override
    public AuthzResponse evaluate(AuthzRequest request) {
        OpaRequest opaRequest = toOpaRequest(request);

        try {
            logger.debug("Sending evaluation request to OPA: {}", policyPath);

            OpaResponse response = webClient.post()
                    .uri(policyPath)
                    .bodyValue(opaRequest)
                    .retrieve()
                    .bodyToMono(OpaResponse.class)
                    .timeout(timeout)
                    .block();

            if (response == null) {
                throw new PolicyEvaluationException(PDP_TYPE, PolicyEvaluationException.ErrorCode.PDP_ERROR,
                        "Received null response from OPA");
            }

            boolean decision = resolveDecision(response);
            logger.debug("Received response from OPA: decision={}", decision);

            Map<String, Object> context = new HashMap<>();
            if (response.decisionId() != null) {
                context.put("decision_id", response.decisionId());
            }

            return new AuthzResponse(decision, context);

        } catch (WebClientResponseException e) {
            logger.error("HTTP error from OPA: {} {}", e.getStatusCode(), e.getMessage());
            throw mapException(e);
        } catch (PolicyEvaluationException e) {
            throw e;
        } catch (Exception e) {
            logger.error("Error communicating with OPA: {}", e.getMessage(), e);
            throw new PolicyEvaluationException(PDP_TYPE, PolicyEvaluationException.ErrorCode.CONNECTION_ERROR,
                    "Failed to communicate with OPA: " + e.getMessage(), e);
        }
    }

    @Override
    public String getType() {
        return PDP_TYPE;
    }

    @Override
    public boolean isHealthy() {
        try {
            webClient.get()
                    .uri("/health")
                    .retrieve()
                    .toBodilessEntity()
                    .timeout(Duration.ofSeconds(5))
                    .block();
            return true;
        } catch (Exception e) {
            logger.warn("Health check failed for OPA: {}", e.getMessage());
            return false;
        }
    }

    private OpaRequest toOpaRequest(AuthzRequest request) {
        Map<String, Object> input = new HashMap<>();

        // Subject
        Map<String, Object> subject = new HashMap<>();
        subject.put("type", request.subject().type());
        subject.put("id", request.subject().id());
        if (!request.subject().properties().isEmpty()) {
            subject.putAll(request.subject().properties());
        }
        input.put("subject", subject);

        // Resource
        Map<String, Object> resource = new HashMap<>();
        resource.put("type", request.resource().type());
        if (request.resource().id() != null) {
            resource.put("id", request.resource().id());
        }
        if (!request.resource().properties().isEmpty()) {
            resource.putAll(request.resource().properties());
        }
        input.put("resource", resource);

        // Action
        Map<String, Object> action = new HashMap<>();
        action.put("name", request.action().name());
        if (!request.action().properties().isEmpty()) {
            action.putAll(request.action().properties());
        }
        input.put("action", action);

        // Context
        if (!request.context().values().isEmpty()) {
            input.put("context", request.context().values());
        }

        return new OpaRequest(input);
    }

    /**
     * Resolves the decision from OPA response.
     * OPA can return different result types depending on the policy.
     */
    private boolean resolveDecision(OpaResponse response) {
        Object result = response.result();

        if (result == null) {
            // No result means policy didn't match - deny by default
            return false;
        }

        if (result instanceof Boolean) {
            return (Boolean) result;
        }

        if (result instanceof Map) {
            // Try to find an "allow" or "allowed" key in the result
            Map<?, ?> resultMap = (Map<?, ?>) result;
            Object allow = resultMap.get("allow");
            if (allow == null) {
                allow = resultMap.get("allowed");
            }
            if (allow instanceof Boolean) {
                return (Boolean) allow;
            }
        }

        // If we can't determine the decision, log a warning and deny
        logger.warn("Unable to resolve decision from OPA result: {}. Defaulting to deny.", result);
        return false;
    }

    private PolicyEvaluationException mapException(WebClientResponseException e) {
        PolicyEvaluationException.ErrorCode errorCode = switch (e.getStatusCode().value()) {
            case 400 -> PolicyEvaluationException.ErrorCode.INVALID_REQUEST;
            case 401 -> PolicyEvaluationException.ErrorCode.AUTHENTICATION_ERROR;
            case 404 -> PolicyEvaluationException.ErrorCode.POLICY_NOT_FOUND;
            case 408, 504 -> PolicyEvaluationException.ErrorCode.TIMEOUT;
            default -> PolicyEvaluationException.ErrorCode.PDP_ERROR;
        };
        return new PolicyEvaluationException(PDP_TYPE, errorCode,
                "HTTP " + e.getStatusCode().value() + ": " + e.getMessage(), e);
    }

    // OPA request/response DTOs

    record OpaRequest(Map<String, Object> input) {}

    record OpaResponse(
            Object result,
            @JsonProperty("decision_id") String decisionId
    ) {}
}
