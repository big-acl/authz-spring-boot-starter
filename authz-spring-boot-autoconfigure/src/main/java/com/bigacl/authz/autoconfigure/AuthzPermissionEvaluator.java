package com.bigacl.authz.autoconfigure;

import com.bigacl.authz.core.cache.AuthzCacheProvider;
import com.bigacl.authz.core.model.*;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.core.pdp.PolicyEvaluationException;
import com.bigacl.authz.core.resolver.AuthzContextProvider;
import com.bigacl.authz.core.resolver.ResourceConverter;
import com.bigacl.authz.core.resolver.SubjectResolver;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.core.Authentication;

import java.io.Serializable;
import java.util.List;
import java.util.Optional;

/**
 * Spring Security PermissionEvaluator that delegates to a PDP for authorization decisions.
 * Integrates with hasPermission() expressions in @PreAuthorize and @PostAuthorize annotations.
 */
public class AuthzPermissionEvaluator implements PermissionEvaluator {

    private static final Logger logger = LoggerFactory.getLogger(AuthzPermissionEvaluator.class);

    private final PolicyDecisionPoint pdp;
    private final SubjectResolver subjectResolver;
    private final List<ResourceConverter> resourceConverters;
    private final AuthzContextProvider contextProvider;
    private final AuthzCacheProvider cacheProvider;
    private final AuthzProperties properties;

    public AuthzPermissionEvaluator(
            PolicyDecisionPoint pdp,
            SubjectResolver subjectResolver,
            List<ResourceConverter> resourceConverters,
            AuthzContextProvider contextProvider,
            AuthzCacheProvider cacheProvider,
            AuthzProperties properties) {
        this.pdp = pdp;
        this.subjectResolver = subjectResolver;
        this.resourceConverters = resourceConverters != null ? resourceConverters : List.of();
        this.contextProvider = contextProvider;
        this.cacheProvider = cacheProvider;
        this.properties = properties;
    }

    /**
     * Evaluates permission for a domain object.
     * Used with: @PreAuthorize("hasPermission(#object, 'permission')")
     */
    @Override
    public boolean hasPermission(Authentication authentication, Object targetDomainObject, Object permission) {
        if (authentication == null || !authentication.isAuthenticated()) {
            logger.debug("Denying access: authentication is null or not authenticated");
            return false;
        }

        if (targetDomainObject == null) {
            logger.debug("Denying access: target domain object is null");
            return false;
        }

        try {
            Subject subject = subjectResolver.resolve(authentication);
            Resource resource = convertToResource(targetDomainObject);
            Action action = Action.fromPermission(permission);
            AuthzContext context = contextProvider != null ? contextProvider.provide() : AuthzContext.empty();

            AuthzRequest request = new AuthzRequest(subject, resource, action, context);
            return evaluate(request);
        } catch (Exception e) {
            logger.error("Error evaluating permission for object {}: {}", targetDomainObject.getClass().getSimpleName(), e.getMessage(), e);
            return handleError(e);
        }
    }

    /**
     * Evaluates permission for a resource identified by type and id.
     * Used with: @PreAuthorize("hasPermission(#id, 'ResourceType', 'permission')")
     */
    @Override
    public boolean hasPermission(Authentication authentication, Serializable targetId, String targetType, Object permission) {
        if (authentication == null || !authentication.isAuthenticated()) {
            logger.debug("Denying access: authentication is null or not authenticated");
            return false;
        }

        if (targetType == null) {
            logger.debug("Denying access: target type is null");
            return false;
        }

        try {
            Subject subject = subjectResolver.resolve(authentication);
            Resource resource = new Resource(targetType, targetId != null ? targetId.toString() : null);
            Action action = Action.fromPermission(permission);
            AuthzContext context = contextProvider != null ? contextProvider.provide() : AuthzContext.empty();

            AuthzRequest request = new AuthzRequest(subject, resource, action, context);
            return evaluate(request);
        } catch (Exception e) {
            logger.error("Error evaluating permission for {}:{}: {}", targetType, targetId, e.getMessage(), e);
            return handleError(e);
        }
    }

    /**
     * Evaluates an authorization request, checking cache first.
     */
    private boolean evaluate(AuthzRequest request) {
        // Check cache first
        if (cacheProvider != null) {
            Optional<AuthzResponse> cached = cacheProvider.get(request);
            if (cached.isPresent()) {
                boolean decision = cached.get().decision();
                if (decision) {
                    logger.debug("Cache hit for request: subject={}, resource={}, action={}",
                            request.subject().id(), request.resource().id(), request.action().name());
                } else {
                    logger.warn("Authorization decision: DENY (cached) for subject={}, resource={}, action={}",
                            request.subject().id(), request.resource().id(), request.action().name());
                }
                return decision;
            }
        }

        // Evaluate against PDP
        logger.debug("Evaluating request: subject={}/{}, resource={}/{}, action={}",
                request.subject().type(), request.subject().id(),
                request.resource().type(), request.resource().id(),
                request.action().name());

        AuthzResponse response = pdp.evaluate(request);

        // Cache the result
        if (cacheProvider != null) {
            cacheProvider.put(request, response);
        }

        if (response.decision()) {
            logger.debug("Authorization decision: PERMIT for subject={}, resource={}, action={}",
                    request.subject().id(), request.resource().id(), request.action().name());
        } else {
            logger.warn("Authorization decision: DENY for subject={}, resource={}, action={}",
                    request.subject().id(), request.resource().id(), request.action().name());
        }

        return response.decision();
    }

    /**
     * Converts a domain object to a Resource using registered converters.
     */
    private Resource convertToResource(Object domainObject) {
        // Try registered converters in priority order
        for (ResourceConverter converter : resourceConverters) {
            if (converter.supports(domainObject.getClass())) {
                return converter.convert(domainObject);
            }
        }

        // Default conversion: use class name as type and toString() as id
        String type = domainObject.getClass().getSimpleName();
        String id = extractId(domainObject);
        return new Resource(type, id);
    }

    /**
     * Extracts an ID from a domain object using common patterns.
     */
    private String extractId(Object domainObject) {
        // Try common getter methods
        try {
            var method = domainObject.getClass().getMethod("getId");
            Object id = method.invoke(domainObject);
            return id != null ? id.toString() : null;
        } catch (NoSuchMethodException e) {
            // Try "id" field directly
            try {
                var field = domainObject.getClass().getDeclaredField("id");
                field.setAccessible(true);
                Object id = field.get(domainObject);
                return id != null ? id.toString() : null;
            } catch (Exception ignored) {
                // Fall through
            }
        } catch (Exception ignored) {
            // Fall through
        }

        // Last resort: use toString
        return domainObject.toString();
    }

    /**
     * Handles errors during permission evaluation.
     */
    private boolean handleError(Exception e) {
        if (properties.isFailClosed()) {
            logger.warn("Fail-closed: denying access due to error");
            return false;
        } else {
            logger.warn("Fail-open: allowing access despite error");
            return true;
        }
    }
}
