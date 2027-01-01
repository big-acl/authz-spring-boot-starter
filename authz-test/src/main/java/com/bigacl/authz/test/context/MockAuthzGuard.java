package com.bigacl.authz.test.context;

import com.bigacl.authz.autoconfigure.AuthzPermissionEvaluator;
import com.bigacl.authz.core.cache.AuthzCacheProvider;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.test.MockPolicyDecisionPoint;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.security.access.PermissionEvaluator;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

/**
 * Checks, once the test context is built, that tests really run against the simulated PDP
 * through the real PEP. A context in which they would not fails to start, with the reason.
 */
final class MockAuthzGuard implements SmartInitializingSingleton {

    private static final Logger logger = LoggerFactory.getLogger(MockAuthzGuard.class);

    private final ListableBeanFactory beanFactory;

    private final boolean allowOtherPdpBeans;

    MockAuthzGuard(ListableBeanFactory beanFactory, boolean allowOtherPdpBeans) {
        this.beanFactory = beanFactory;
        this.allowOtherPdpBeans = allowOtherPdpBeans;
    }

    @Override
    public void afterSingletonsInstantiated() {
        List<String> problems = new ArrayList<>();
        otherPolicyDecisionPoints(problems);
        missingPermissionEvaluator(problems);
        decisionCache(problems);
        if (!problems.isEmpty()) {
            throw new IllegalStateException(String.join("\n", problems));
        }
    }

    private void otherPolicyDecisionPoints(List<String> problems) {
        Map<String, PolicyDecisionPoint> others = beansOfType(PolicyDecisionPoint.class);
        others.values().removeIf(MockPolicyDecisionPoint.class::isInstance);
        if (others.isEmpty()) {
            return;
        }
        String found = "authz-test: the test context contains " + (others.size() == 1
                ? "a PolicyDecisionPoint bean other than the mock: "
                : others.size() + " PolicyDecisionPoint beans other than the mock: ") + describe(others) + ".";
        if (allowOtherPdpBeans) {
            logger.warn("{} Accepted by allowOtherPdpBeans = true: the mock is the primary bean and the PEP uses it.",
                    found);
        } else {
            problems.add(found + " Code that injects one of them would call it instead of the simulated PDP."
                    + " Keep such beans out of the test context, or accept them with"
                    + " @AutoConfigureMockAuthz(allowOtherPdpBeans = true): the mock stays the primary bean.");
        }
    }

    private void missingPermissionEvaluator(List<String> problems) {
        Map<String, PermissionEvaluator> evaluators = beansOfType(PermissionEvaluator.class);
        if (evaluators.values().stream().anyMatch(AuthzPermissionEvaluator.class::isInstance)) {
            return;
        }
        problems.add("authz-test: the test context has no AuthzPermissionEvaluator, so hasPermission() expressions"
                + " would not reach the simulated PDP. " + (evaluators.isEmpty()
                ? "Usual cause: Spring Security's method-security support (spring-security-config) is not on the"
                + " classpath."
                : "Another PermissionEvaluator bean is declared and takes its place: " + describe(evaluators) + "."));
    }

    private void decisionCache(List<String> problems) {
        Map<String, AuthzCacheProvider> caches = beansOfType(AuthzCacheProvider.class);
        if (!caches.isEmpty()) {
            problems.add("authz-test: the test context contains an AuthzCacheProvider bean: " + describe(caches)
                    + ". Decisions served from a cache would bypass the simulated PDP, and could be shared between"
                    + " tests. Keep it out of the contexts that use @AutoConfigureMockAuthz.");
        }
    }

    /**
     * Sorted by bean name, so that messages are stable.
     */
    private <T> Map<String, T> beansOfType(Class<T> type) {
        return new TreeMap<>(beanFactory.getBeansOfType(type));
    }

    private static String describe(Map<String, ?> beans) {
        return beans.entrySet().stream()
                .map(bean -> "'" + bean.getKey() + "' (" + bean.getValue().getClass().getName() + ")")
                .collect(Collectors.joining(", "));
    }
}
