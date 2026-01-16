package com.bigacl.authz.pdp.authzen;

import com.bigacl.authz.autoconfigure.AuthzProperties;
import com.bigacl.authz.core.model.*;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.core.pdp.PolicyEvaluationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;

import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * Policy Decision Point implementation for OpenID AuthZEN compliant PDPs.
 * Implements the Authorization API 1.0 specification.
 *
 * @see <a href="https://openid.net/specs/authorization-api-1_0.html">OpenID AuthZEN</a>
 */
public class AuthzenPolicyDecisionPoint implements PolicyDecisionPoint {

    private static final Logger logger = LoggerFactory.getLogger(AuthzenPolicyDecisionPoint.class);
    private static final String PDP_TYPE = "authzen";

    private final WebClient webClient;
    private final String accessEvaluationPath;
    private final String accessEvaluationsPath;
    private final Duration timeout;

    public AuthzenPolicyDecisionPoint(AuthzProperties.AuthzenProperties properties) {
        this.accessEvaluationPath = properties.getAccessEvaluationPath();
        this.accessEvaluationsPath = properties.getAccessEvaluationsPath();
        this.timeout = properties.getTimeout();

        WebClient.Builder builder = WebClient.builder()
                .baseUrl(properties.getBaseUrl())
                .defaultHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                .defaultHeader(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE);

        if (properties.getAuthToken() != null && !properties.getAuthToken().isBlank()) {
            builder.defaultHeader(HttpHeaders.AUTHORIZATION, "Bearer " + properties.getAuthToken());
        }

        this.webClient = builder.build();

        logger.info("Initialized AuthZEN PDP with baseUrl: {}", properties.getBaseUrl());
    }

    /**
     * Constructor for testing with custom WebClient.
     */
    AuthzenPolicyDecisionPoint(WebClient webClient, String accessEvaluationPath, String accessEvaluationsPath, Duration timeout) {
        this.webClient = webClient;
        this.accessEvaluationPath = accessEvaluationPath;
        this.accessEvaluationsPath = accessEvaluationsPath;
        this.timeout = timeout;
    }

    @Override
    public AuthzResponse evaluate(AuthzRequest request) {
        AuthzenRequest authzenRequest = toAuthzenRequest(request);

        try {
            logger.debug("Sending evaluation request to AuthZEN PDP: {}", accessEvaluationPath);

            AuthzenResponse response = webClient.post()
                    .uri(accessEvaluationPath)
                    .bodyValue(authzenRequest)
                    .retrieve()
                    .bodyToMono(AuthzenResponse.class)
                    .timeout(timeout)
                    .block();

            if (response == null) {
                throw new PolicyEvaluationException(PDP_TYPE, PolicyEvaluationException.ErrorCode.PDP_ERROR,
                        "Received null response from PDP");
            }

            logger.debug("Received response from AuthZEN PDP: decision={}", response.decision());
            return toAuthzResponse(response);

        } catch (WebClientResponseException e) {
            logger.error("HTTP error from AuthZEN PDP: {} {}", e.getStatusCode(), e.getMessage());
            throw mapException(e);
        } catch (PolicyEvaluationException e) {
            throw e;
        } catch (Exception e) {
            logger.error("Error communicating with AuthZEN PDP: {}", e.getMessage(), e);
            throw new PolicyEvaluationException(PDP_TYPE, PolicyEvaluationException.ErrorCode.CONNECTION_ERROR,
                    "Failed to communicate with PDP: " + e.getMessage(), e);
        }
    }

    @Override
    public List<AuthzResponse> evaluateBatch(List<AuthzRequest> requests) {
        AuthzenBatchRequest batchRequest = toAuthzenBatchRequest(requests);

        try {
            logger.debug("Sending batch evaluation request to AuthZEN PDP with {} evaluations", requests.size());

            AuthzenBatchResponse response = webClient.post()
                    .uri(accessEvaluationsPath)
                    .bodyValue(batchRequest)
                    .retrieve()
                    .bodyToMono(AuthzenBatchResponse.class)
                    .timeout(timeout)
                    .block();

            if (response == null || response.evaluations() == null) {
                throw new PolicyEvaluationException(PDP_TYPE, PolicyEvaluationException.ErrorCode.PDP_ERROR,
                        "Received null response from PDP");
            }

            logger.debug("Received batch response from AuthZEN PDP with {} evaluations", response.evaluations().size());
            return response.evaluations().stream()
                    .map(this::toAuthzResponse)
                    .toList();

        } catch (WebClientResponseException e) {
            logger.error("HTTP error from AuthZEN PDP during batch evaluation: {} {}", e.getStatusCode(), e.getMessage());
            throw mapException(e);
        } catch (PolicyEvaluationException e) {
            throw e;
        } catch (Exception e) {
            logger.error("Error during batch evaluation with AuthZEN PDP: {}", e.getMessage(), e);
            throw new PolicyEvaluationException(PDP_TYPE, PolicyEvaluationException.ErrorCode.CONNECTION_ERROR,
                    "Failed to communicate with PDP: " + e.getMessage(), e);
        }
    }

    @Override
    public String getType() {
        return PDP_TYPE;
    }

    @Override
    public boolean isHealthy() {
        try {
            // Try to reach the PDP with a simple request
            webClient.get()
                    .uri("/.well-known/authzen-configuration")
                    .retrieve()
                    .toBodilessEntity()
                    .timeout(Duration.ofSeconds(5))
                    .block();
            return true;
        } catch (Exception e) {
            logger.warn("Health check failed for AuthZEN PDP: {}", e.getMessage());
            return false;
        }
    }

    private AuthzenRequest toAuthzenRequest(AuthzRequest request) {
        return new AuthzenRequest(
                new AuthzenSubject(request.subject().type(), request.subject().id(), request.subject().properties()),
                new AuthzenResource(request.resource().type(), request.resource().id(), request.resource().properties()),
                new AuthzenAction(request.action().name(), request.action().properties()),
                request.context().values().isEmpty() ? null : request.context().values()
        );
    }

    private AuthzenBatchRequest toAuthzenBatchRequest(List<AuthzRequest> requests) {
        List<AuthzenEvaluation> evaluations = requests.stream()
                .map(r -> new AuthzenEvaluation(
                        new AuthzenSubject(r.subject().type(), r.subject().id(), r.subject().properties()),
                        new AuthzenResource(r.resource().type(), r.resource().id(), r.resource().properties()),
                        new AuthzenAction(r.action().name(), r.action().properties()),
                        r.context().values().isEmpty() ? null : r.context().values()
                ))
                .toList();
        return new AuthzenBatchRequest(evaluations);
    }

    private AuthzResponse toAuthzResponse(AuthzenResponse response) {
        return new AuthzResponse(response.decision(), response.context() != null ? response.context() : Map.of());
    }

    private PolicyEvaluationException mapException(WebClientResponseException e) {
        PolicyEvaluationException.ErrorCode errorCode = switch (e.getStatusCode().value()) {
            case 400 -> PolicyEvaluationException.ErrorCode.INVALID_REQUEST;
            case 401 -> PolicyEvaluationException.ErrorCode.AUTHENTICATION_ERROR;
            case 403 -> PolicyEvaluationException.ErrorCode.AUTHENTICATION_ERROR;
            case 404 -> PolicyEvaluationException.ErrorCode.POLICY_NOT_FOUND;
            case 408, 504 -> PolicyEvaluationException.ErrorCode.TIMEOUT;
            default -> PolicyEvaluationException.ErrorCode.PDP_ERROR;
        };
        return new PolicyEvaluationException(PDP_TYPE, errorCode,
                "HTTP " + e.getStatusCode().value() + ": " + e.getMessage(), e);
    }

    // AuthZEN request/response DTOs

    record AuthzenRequest(
            AuthzenSubject subject,
            AuthzenResource resource,
            AuthzenAction action,
            Map<String, Object> context
    ) {}

    record AuthzenSubject(String type, String id, Map<String, Object> properties) {}
    record AuthzenResource(String type, String id, Map<String, Object> properties) {}
    record AuthzenAction(String name, Map<String, Object> properties) {}

    record AuthzenResponse(boolean decision, Map<String, Object> context) {}

    record AuthzenBatchRequest(List<AuthzenEvaluation> evaluations) {}
    record AuthzenEvaluation(
            AuthzenSubject subject,
            AuthzenResource resource,
            AuthzenAction action,
            Map<String, Object> context
    ) {}
    record AuthzenBatchResponse(List<AuthzenResponse> evaluations) {}
}
