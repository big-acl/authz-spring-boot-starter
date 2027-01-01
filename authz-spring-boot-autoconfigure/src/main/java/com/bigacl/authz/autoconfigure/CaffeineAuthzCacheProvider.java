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
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * Caffeine-based implementation of AuthzCacheProvider.
 * Provides high-performance in-memory caching for authorization decisions.
 * <p>
 * The cache key is made of the subject, the resource, the action and the context values,
 * except the context keys listed as ignored. Ignored keys are meant for values that change
 * on every request (timestamp, correlation id) and would otherwise prevent any cache hit.
 */
public class CaffeineAuthzCacheProvider implements AuthzCacheProvider {

    private static final Logger logger = LoggerFactory.getLogger(CaffeineAuthzCacheProvider.class);

    private final Cache<CacheKey, AuthzResponse> cache;
    private final ConcurrentMap<String, ConcurrentMap<CacheKey, Boolean>> subjectIndex;
    private final ConcurrentMap<String, ConcurrentMap<CacheKey, Boolean>> resourceIndex;
    private final Set<String> ignoredContextKeys;

    /**
     * Creates a cache whose key includes every context value.
     */
    public CaffeineAuthzCacheProvider(Duration ttl, long maxSize) {
        this(ttl, maxSize, Set.of());
    }

    /**
     * @param ignoredContextKeys context keys left out of the cache key
     */
    public CaffeineAuthzCacheProvider(Duration ttl, long maxSize, Set<String> ignoredContextKeys) {
        this.ignoredContextKeys = ignoredContextKeys != null ? Set.copyOf(ignoredContextKeys) : Set.of();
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

        logger.info("Initialized Caffeine cache with TTL={}, maxSize={}, ignoredContextKeys={}",
                ttl, maxSize, this.ignoredContextKeys);
    }

    @Override
    public Optional<AuthzResponse> get(AuthzRequest request) {
        CacheKey key = cacheKey(request);
        AuthzResponse response = cache.getIfPresent(key);
        return Optional.ofNullable(response);
    }

    @Override
    public void put(AuthzRequest request, AuthzResponse response) {
        CacheKey key = cacheKey(request);
        cache.put(key, response);
        addToIndexes(key, request);
    }

    @Override
    public void invalidate(AuthzRequest request) {
        CacheKey key = cacheKey(request);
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

    private CacheKey cacheKey(AuthzRequest request) {
        Map<String, Object> context = new HashMap<>(request.context().values());
        context.keySet().removeAll(ignoredContextKeys);
        return new CacheKey(
                request.subject().type(),
                request.subject().id(),
                request.resource().type(),
                request.resource().id(),
                request.action().name(),
                context
        );
    }

    /**
     * Cache key that uniquely identifies an authorization request.
     * <p>
     * Holds the context values themselves rather than their hash code: two different
     * contexts with the same hash code must not share a cached decision.
     */
    private record CacheKey(
            String subjectType,
            String subjectId,
            String resourceType,
            String resourceId,
            String actionName,
            Map<String, Object> context
    ) {
    }
}
