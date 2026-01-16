package com.bigacl.authz.core.cache;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;

import java.util.Optional;

/**
 * Provides caching for authorization decisions.
 * Implementations can use different caching strategies (in-memory, distributed, etc.).
 */
public interface AuthzCacheProvider {

    /**
     * Gets a cached response for the given request.
     *
     * @param request The authorization request
     * @return The cached response, or empty if not cached
     */
    Optional<AuthzResponse> get(AuthzRequest request);

    /**
     * Caches a response for the given request.
     *
     * @param request  The authorization request
     * @param response The authorization response to cache
     */
    void put(AuthzRequest request, AuthzResponse response);

    /**
     * Invalidates the cache entry for the given request.
     *
     * @param request The authorization request to invalidate
     */
    void invalidate(AuthzRequest request);

    /**
     * Invalidates all cache entries for a specific subject.
     *
     * @param subjectType The subject type
     * @param subjectId   The subject ID
     */
    void invalidateBySubject(String subjectType, String subjectId);

    /**
     * Invalidates all cache entries for a specific resource.
     *
     * @param resourceType The resource type
     * @param resourceId   The resource ID
     */
    void invalidateByResource(String resourceType, String resourceId);

    /**
     * Invalidates all cache entries.
     */
    void invalidateAll();

    /**
     * Returns cache statistics.
     *
     * @return The cache statistics
     */
    CacheStatistics getStatistics();

    /**
     * Cache statistics.
     */
    record CacheStatistics(
            long hitCount,
            long missCount,
            long evictionCount,
            long size
    ) {
        public double hitRate() {
            long total = hitCount + missCount;
            return total == 0 ? 0.0 : (double) hitCount / total;
        }
    }
}
