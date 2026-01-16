package com.bigacl.authz.pdp.avp;

import com.bigacl.authz.autoconfigure.AuthzProperties;
import com.bigacl.authz.core.model.*;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.core.pdp.PolicyEvaluationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.verifiedpermissions.VerifiedPermissionsClient;
import software.amazon.awssdk.services.verifiedpermissions.VerifiedPermissionsClientBuilder;
import software.amazon.awssdk.services.verifiedpermissions.model.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Policy Decision Point implementation for Amazon Verified Permissions (AVP).
 *
 * @see <a href="https://docs.aws.amazon.com/verifiedpermissions/latest/apireference/">AVP API Reference</a>
 */
public class AvpPolicyDecisionPoint implements PolicyDecisionPoint {

    private static final Logger logger = LoggerFactory.getLogger(AvpPolicyDecisionPoint.class);
    private static final String PDP_TYPE = "avp";

    private final VerifiedPermissionsClient client;
    private final String policyStoreId;

    public AvpPolicyDecisionPoint(AuthzProperties.AvpProperties properties) {
        this.policyStoreId = properties.getPolicyStoreId();

        VerifiedPermissionsClientBuilder builder = VerifiedPermissionsClient.builder();

        if (properties.getRegion() != null && !properties.getRegion().isBlank()) {
            builder.region(Region.of(properties.getRegion()));
        }

        this.client = builder.build();

        logger.info("Initialized AVP PDP with policyStoreId: {}, region: {}",
                policyStoreId, properties.getRegion());
    }

    /**
     * Constructor for testing with custom client.
     */
    AvpPolicyDecisionPoint(VerifiedPermissionsClient client, String policyStoreId) {
        this.client = client;
        this.policyStoreId = policyStoreId;
    }

    @Override
    public AuthzResponse evaluate(AuthzRequest request) {
        try {
            logger.debug("Sending evaluation request to AVP for policyStoreId: {}", policyStoreId);

            IsAuthorizedRequest avpRequest = buildIsAuthorizedRequest(request);
            IsAuthorizedResponse response = client.isAuthorized(avpRequest);

            boolean decision = response.decision() == Decision.ALLOW;
            logger.debug("Received response from AVP: decision={}", decision);

            Map<String, Object> context = new HashMap<>();
            if (!response.determiningPolicies().isEmpty()) {
                List<String> policyIds = response.determiningPolicies().stream()
                        .map(DeterminingPolicyItem::policyId)
                        .toList();
                context.put("determining_policies", policyIds);
            }
            if (!response.errors().isEmpty()) {
                List<String> errors = response.errors().stream()
                        .map(EvaluationErrorItem::errorDescription)
                        .toList();
                context.put("errors", errors);
            }

            return new AuthzResponse(decision, context);

        } catch (ValidationException e) {
            logger.error("Validation error from AVP: {}", e.getMessage());
            throw new PolicyEvaluationException(PDP_TYPE, PolicyEvaluationException.ErrorCode.INVALID_REQUEST,
                    "Validation error: " + e.getMessage(), e);
        } catch (ResourceNotFoundException e) {
            logger.error("Resource not found in AVP: {}", e.getMessage());
            throw new PolicyEvaluationException(PDP_TYPE, PolicyEvaluationException.ErrorCode.POLICY_NOT_FOUND,
                    "Policy store or resource not found: " + e.getMessage(), e);
        } catch (AccessDeniedException e) {
            logger.error("Access denied to AVP: {}", e.getMessage());
            throw new PolicyEvaluationException(PDP_TYPE, PolicyEvaluationException.ErrorCode.AUTHENTICATION_ERROR,
                    "Access denied: " + e.getMessage(), e);
        } catch (ThrottlingException e) {
            logger.error("AVP request throttled: {}", e.getMessage());
            throw new PolicyEvaluationException(PDP_TYPE, PolicyEvaluationException.ErrorCode.TIMEOUT,
                    "Request throttled: " + e.getMessage(), e);
        } catch (VerifiedPermissionsException e) {
            logger.error("AVP error: {}", e.getMessage());
            throw new PolicyEvaluationException(PDP_TYPE, PolicyEvaluationException.ErrorCode.PDP_ERROR,
                    "AVP error: " + e.getMessage(), e);
        } catch (PolicyEvaluationException e) {
            throw e;
        } catch (Exception e) {
            logger.error("Error communicating with AVP: {}", e.getMessage(), e);
            throw new PolicyEvaluationException(PDP_TYPE, PolicyEvaluationException.ErrorCode.CONNECTION_ERROR,
                    "Failed to communicate with AVP: " + e.getMessage(), e);
        }
    }

    @Override
    public List<AuthzResponse> evaluateBatch(List<AuthzRequest> requests) {
        try {
            logger.debug("Sending batch evaluation request to AVP with {} items", requests.size());

            List<BatchIsAuthorizedInputItem> items = requests.stream()
                    .map(this::buildBatchInputItem)
                    .toList();

            BatchIsAuthorizedRequest batchRequest = BatchIsAuthorizedRequest.builder()
                    .policyStoreId(policyStoreId)
                    .requests(items)
                    .build();

            BatchIsAuthorizedResponse response = client.batchIsAuthorized(batchRequest);

            logger.debug("Received batch response from AVP with {} results", response.results().size());

            return response.results().stream()
                    .map(this::mapBatchResult)
                    .toList();

        } catch (VerifiedPermissionsException e) {
            logger.error("AVP batch error: {}", e.getMessage());
            // Fall back to sequential evaluation
            logger.info("Falling back to sequential evaluation");
            return PolicyDecisionPoint.super.evaluateBatch(requests);
        } catch (Exception e) {
            logger.error("Error during batch evaluation with AVP: {}", e.getMessage(), e);
            throw new PolicyEvaluationException(PDP_TYPE, PolicyEvaluationException.ErrorCode.CONNECTION_ERROR,
                    "Failed to communicate with AVP: " + e.getMessage(), e);
        }
    }

    @Override
    public String getType() {
        return PDP_TYPE;
    }

    @Override
    public boolean isHealthy() {
        try {
            // Try to get policy store to verify connectivity
            client.getPolicy(GetPolicyRequest.builder()
                    .policyStoreId(policyStoreId)
                    .policyId("health-check-nonexistent")
                    .build());
            return true;
        } catch (ResourceNotFoundException e) {
            // Policy not found is expected, but it means we can connect
            return true;
        } catch (Exception e) {
            logger.warn("Health check failed for AVP: {}", e.getMessage());
            return false;
        }
    }

    private IsAuthorizedRequest buildIsAuthorizedRequest(AuthzRequest request) {
        IsAuthorizedRequest.Builder builder = IsAuthorizedRequest.builder()
                .policyStoreId(policyStoreId);

        // Principal (Subject)
        builder.principal(EntityIdentifier.builder()
                .entityType(request.subject().type())
                .entityId(request.subject().id())
                .build());

        // Action
        builder.action(ActionIdentifier.builder()
                .actionType("Action")
                .actionId(request.action().name())
                .build());

        // Resource
        EntityIdentifier.Builder resourceBuilder = EntityIdentifier.builder()
                .entityType(request.resource().type());
        if (request.resource().id() != null) {
            resourceBuilder.entityId(request.resource().id());
        }
        builder.resource(resourceBuilder.build());

        // Context
        if (!request.context().values().isEmpty()) {
            builder.context(ContextDefinition.builder()
                    .contextMap(convertToAttributeValues(request.context().values()))
                    .build());
        }

        // Entities (from subject and resource properties)
        List<EntityItem> entities = buildEntities(request);
        if (!entities.isEmpty()) {
            builder.entities(EntitiesDefinition.builder()
                    .entityList(entities)
                    .build());
        }

        return builder.build();
    }

    private BatchIsAuthorizedInputItem buildBatchInputItem(AuthzRequest request) {
        BatchIsAuthorizedInputItem.Builder builder = BatchIsAuthorizedInputItem.builder();

        // Principal (Subject)
        builder.principal(EntityIdentifier.builder()
                .entityType(request.subject().type())
                .entityId(request.subject().id())
                .build());

        // Action
        builder.action(ActionIdentifier.builder()
                .actionType("Action")
                .actionId(request.action().name())
                .build());

        // Resource
        EntityIdentifier.Builder resourceBuilder = EntityIdentifier.builder()
                .entityType(request.resource().type());
        if (request.resource().id() != null) {
            resourceBuilder.entityId(request.resource().id());
        }
        builder.resource(resourceBuilder.build());

        // Context
        if (!request.context().values().isEmpty()) {
            builder.context(ContextDefinition.builder()
                    .contextMap(convertToAttributeValues(request.context().values()))
                    .build());
        }

        return builder.build();
    }

    private AuthzResponse mapBatchResult(BatchIsAuthorizedOutputItem item) {
        boolean decision = item.decision() == Decision.ALLOW;

        Map<String, Object> context = new HashMap<>();
        if (!item.determiningPolicies().isEmpty()) {
            List<String> policyIds = item.determiningPolicies().stream()
                    .map(DeterminingPolicyItem::policyId)
                    .toList();
            context.put("determining_policies", policyIds);
        }
        if (!item.errors().isEmpty()) {
            List<String> errors = item.errors().stream()
                    .map(EvaluationErrorItem::errorDescription)
                    .toList();
            context.put("errors", errors);
        }

        return new AuthzResponse(decision, context);
    }

    private List<EntityItem> buildEntities(AuthzRequest request) {
        // For now, we don't add entities from properties
        // This could be extended to support parent relationships, etc.
        return List.of();
    }

    private Map<String, AttributeValue> convertToAttributeValues(Map<String, Object> values) {
        return values.entrySet().stream()
                .collect(Collectors.toMap(
                        Map.Entry::getKey,
                        e -> toAttributeValue(e.getValue())
                ));
    }

    private AttributeValue toAttributeValue(Object value) {
        if (value == null) {
            return AttributeValue.builder().string("").build();
        }
        if (value instanceof String s) {
            return AttributeValue.builder().string(s).build();
        }
        if (value instanceof Boolean b) {
            return AttributeValue.builder().booleanValue(b).build();
        }
        if (value instanceof Number n) {
            return AttributeValue.builder().longValue(n.longValue()).build();
        }
        if (value instanceof List<?> list) {
            List<AttributeValue> items = list.stream()
                    .map(this::toAttributeValue)
                    .toList();
            return AttributeValue.builder().set(items).build();
        }
        if (value instanceof Map<?, ?> map) {
            @SuppressWarnings("unchecked")
            Map<String, Object> mapValue = (Map<String, Object>) map;
            return AttributeValue.builder().record(convertToAttributeValues(mapValue)).build();
        }
        // Default: convert to string
        return AttributeValue.builder().string(value.toString()).build();
    }
}
