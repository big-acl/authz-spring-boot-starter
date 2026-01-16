package com.bigacl.authz.autoconfigure;

import com.bigacl.authz.core.cache.AuthzCacheProvider;
import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.stats.CacheStats;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * Caffeine-based implementation of AuthzCacheProvider.
 * Provides high-performance in-memory caching for authorization decisions.
 */
public class CaffeineAuthzCacheProvider implements AuthzCacheProvider {

    private static final Logger logger = LoggerFactory.getLogger(CaffeineAuthzCacheProvider.class);

    private final Cache<CacheKey, AuthzResponse> cache;
    private final ConcurrentMap<String, ConcurrentMap<CacheKey, Boolean>> subjectIndex;
    private final ConcurrentMap<String, ConcurrentMap<CacheKey, Boolean>> resourceIndex;

    public CaffeineAuthzCacheProvider(Duration ttl, long maxSize) {
        this.cache = Caffeine.newBuilder()
                .expireAfterWrite(ttl)
                .maximumSize(maxSize)
                .recordStats()
                .removalListener((key, value, cause) -> {
                    if (key != null) {
                        removeFromIndexes((CacheKey) key);
                    }
                })
                .build();
        this.subjectIndex = new ConcurrentHashMap<>();
        this.resourceIndex = new ConcurrentHashMap<>();

        logger.info("Initialized Caffeine cache with TTL={}, maxSize={}", ttl, maxSize);
    }

    @Override
    public Optional<AuthzResponse> get(AuthzRequest request) {
        CacheKey key = CacheKey.from(request);
        AuthzResponse response = cache.getIfPresent(key);
        return Optional.ofNullable(response);
    }

    @Override
    public void put(AuthzRequest request, AuthzResponse response) {
        CacheKey key = CacheKey.from(request);
        cache.put(key, response);
        addToIndexes(key, request);
    }

    @Override
    public void invalidate(AuthzRequest request) {
        CacheKey key = CacheKey.from(request);
        cache.invalidate(key);
        removeFromIndexes(key);
    }

    @Override
    public void invalidateBySubject(String subjectType, String subjectId) {
        String indexKey = subjectType + ":" + subjectId;
        ConcurrentMap<CacheKey, Boolean> keys = subjectIndex.remove(indexKey);
        if (keys != null) {
            keys.keySet().forEach(cache::invalidate);
            logger.debug("Invalidated {} cache entries for subject {}", keys.size(), indexKey);
        }
    }

    @Override
    public void invalidateByResource(String resourceType, String resourceId) {
        String indexKey = resourceType + ":" + resourceId;
        ConcurrentMap<CacheKey, Boolean> keys = resourceIndex.remove(indexKey);
        if (keys != null) {
            keys.keySet().forEach(cache::invalidate);
            logger.debug("Invalidated {} cache entries for resource {}", keys.size(), indexKey);
        }
    }

    @Override
    public void invalidateAll() {
        cache.invalidateAll();
        subjectIndex.clear();
        resourceIndex.clear();
        logger.info("Invalidated all cache entries");
    }

    @Override
    public CacheStatistics getStatistics() {
        CacheStats stats = cache.stats();
        return new CacheStatistics(
                stats.hitCount(),
                stats.missCount(),
                stats.evictionCount(),
                cache.estimatedSize()
        );
    }

    private void addToIndexes(CacheKey key, AuthzRequest request) {
        // Index by subject
        String subjectKey = request.subject().type() + ":" + request.subject().id();
        subjectIndex.computeIfAbsent(subjectKey, k -> new ConcurrentHashMap<>()).put(key, Boolean.TRUE);

        // Index by resource
        if (request.resource().id() != null) {
            String resourceKey = request.resource().type() + ":" + request.resource().id();
            resourceIndex.computeIfAbsent(resourceKey, k -> new ConcurrentHashMap<>()).put(key, Boolean.TRUE);
        }
    }

    private void removeFromIndexes(CacheKey key) {
        // Remove from subject index
        String subjectKey = key.subjectType + ":" + key.subjectId;
        ConcurrentMap<CacheKey, Boolean> subjectKeys = subjectIndex.get(subjectKey);
        if (subjectKeys != null) {
            subjectKeys.remove(key);
        }

        // Remove from resource index
        if (key.resourceId != null) {
            String resourceKey = key.resourceType + ":" + key.resourceId;
            ConcurrentMap<CacheKey, Boolean> resourceKeys = resourceIndex.get(resourceKey);
            if (resourceKeys != null) {
                resourceKeys.remove(key);
            }
        }
    }

    /**
     * Cache key that uniquely identifies an authorization request.
     */
    private record CacheKey(
            String subjectType,
            String subjectId,
            String resourceType,
            String resourceId,
            String actionName,
            int contextHash
    ) {
        static CacheKey from(AuthzRequest request) {
            return new CacheKey(
                    request.subject().type(),
                    request.subject().id(),
                    request.resource().type(),
                    request.resource().id(),
                    request.action().name(),
                    request.context().values().hashCode()
            );
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (o == null || getClass() != o.getClass()) return false;
            CacheKey cacheKey = (CacheKey) o;
            return contextHash == cacheKey.contextHash &&
                    Objects.equals(subjectType, cacheKey.subjectType) &&
                    Objects.equals(subjectId, cacheKey.subjectId) &&
                    Objects.equals(resourceType, cacheKey.resourceType) &&
                    Objects.equals(resourceId, cacheKey.resourceId) &&
                    Objects.equals(actionName, cacheKey.actionName);
        }

        @Override
        public int hashCode() {
            return Objects.hash(subjectType, subjectId, resourceType, resourceId, actionName, contextHash);
        }
    }
}
