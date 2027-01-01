package com.bigacl.authz.autoconfigure;

import com.bigacl.authz.core.model.Action;
import com.bigacl.authz.core.model.AuthzContext;
import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;
import com.bigacl.authz.core.model.Resource;
import com.bigacl.authz.core.model.Subject;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class CaffeineAuthzCacheProviderTests {

    private static final Duration TTL = Duration.ofMinutes(5);

    @Test
    void ignoredContextKeysDoNotPreventACacheHit() {
        CaffeineAuthzCacheProvider cache = new CaffeineAuthzCacheProvider(TTL, 100, Set.of("timestamp"));

        cache.put(request(Map.of("tenant_id", "acme", "timestamp", "t1")), AuthzResponse.permit());

        assertThat(cache.get(request(Map.of("tenant_id", "acme", "timestamp", "t2")))).isPresent();
    }

    @Test
    void otherContextValuesArePartOfTheKey() {
        CaffeineAuthzCacheProvider cache = new CaffeineAuthzCacheProvider(TTL, 100, Set.of("timestamp"));

        cache.put(request(Map.of("tenant_id", "acme")), AuthzResponse.permit());

        assertThat(cache.get(request(Map.of("tenant_id", "other")))).isEmpty();
    }

    @Test
    void contextsWithTheSameHashCodeDoNotShareADecision() {
        CaffeineAuthzCacheProvider cache = new CaffeineAuthzCacheProvider(TTL, 100);
        // "Aa" and "BB" have the same hashCode, and so have the two maps
        Map<String, Object> first = Map.of("k", "Aa");
        Map<String, Object> second = Map.of("k", "BB");
        assertThat(first.hashCode()).isEqualTo(second.hashCode());

        cache.put(request(first), AuthzResponse.permit());

        assertThat(cache.get(request(second))).isEmpty();
    }

    @Test
    void withoutIgnoredKeysEveryContextValueCounts() {
        CaffeineAuthzCacheProvider cache = new CaffeineAuthzCacheProvider(TTL, 100);

        cache.put(request(Map.of("timestamp", "t1")), AuthzResponse.permit());

        assertThat(cache.get(request(Map.of("timestamp", "t2")))).isEmpty();
    }

    @Test
    void invalidationBySubjectStillWorks() {
        CaffeineAuthzCacheProvider cache = new CaffeineAuthzCacheProvider(TTL, 100, Set.of("timestamp"));
        AuthzRequest request = request(Map.of("timestamp", "t1"));
        cache.put(request, AuthzResponse.permit());

        cache.invalidateBySubject("user", "alice");

        assertThat(cache.get(request)).isEmpty();
    }

    @Test
    void permissionEvaluatorHitsTheCacheWithTheDefaultContextProvider() {
        AtomicInteger pdpCalls = new AtomicInteger();
        PolicyDecisionPoint pdp = new PolicyDecisionPoint() {
            @Override
            public AuthzResponse evaluate(AuthzRequest request) {
                pdpCalls.incrementAndGet();
                return AuthzResponse.permit();
            }

            @Override
            public String getType() {
                return "stub";
            }
        };
        AuthzProperties properties = new AuthzProperties();
        AuthzPermissionEvaluator evaluator = new AuthzPermissionEvaluator(
                pdp,
                new DefaultSubjectResolver("user"),
                List.of(),
                new DefaultAuthzContextProvider(),
                new CaffeineAuthzCacheProvider(TTL, 100, properties.getCache().getIgnoredContextKeys()),
                properties);
        Authentication alice = new TestingAuthenticationToken("alice", "n/a", "ROLE_USER");

        assertThat(evaluator.hasPermission(alice, "doc-1", "Document", "read")).isTrue();
        assertThat(evaluator.hasPermission(alice, "doc-1", "Document", "read")).isTrue();

        assertThat(pdpCalls).hasValue(1);
    }

    private static AuthzRequest request(Map<String, Object> context) {
        return new AuthzRequest(
                new Subject("user", "alice"),
                new Resource("Document", "doc-1"),
                new Action("read"),
                AuthzContext.of(context));
    }
}
