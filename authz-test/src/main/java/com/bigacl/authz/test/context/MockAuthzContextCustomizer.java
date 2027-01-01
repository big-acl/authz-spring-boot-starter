package com.bigacl.authz.test.context;

import com.bigacl.authz.test.MockPolicyDecisionPoint;
import com.bigacl.authz.test.internal.DefaultMockAuthz;
import com.bigacl.authz.test.internal.MockAuthzStateHolder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.test.context.ContextCustomizer;
import org.springframework.test.context.MergedContextConfiguration;

import java.util.Map;

/**
 * Puts the simulated PDP into a test context before it is refreshed, that is before the
 * conditions of auto-configurations are evaluated.
 * <p>
 * A record: the customizer is part of the key of the context cache, and test classes that
 * opt in with the same settings must share one context.
 *
 * @param allowOtherPdpBeans whether other PDP beans are tolerated in the context
 */
record MockAuthzContextCustomizer(boolean allowOtherPdpBeans) implements ContextCustomizer {

    static final String PROPERTY_SOURCE_NAME = "mockAuthz";

    static final String STATE_HOLDER_BEAN_NAME = "mockAuthzStateHolder";

    static final String POLICY_DECISION_POINT_BEAN_NAME = "mockPolicyDecisionPoint";

    static final String MOCK_AUTHZ_BEAN_NAME = "mockAuthz";

    static final String GUARD_BEAN_NAME = "mockAuthzGuard";

    private static final Logger logger = LoggerFactory.getLogger(MockAuthzContextCustomizer.class);

    @Override
    public void customizeContext(ConfigurableApplicationContext context, MergedContextConfiguration mergedConfig) {
        // First, so that neither the application configuration nor the properties of the test win
        context.getEnvironment().getPropertySources().addFirst(new MapPropertySource(PROPERTY_SOURCE_NAME, Map.of(
                // no connector of this project recognises this type
                "authz.pdp.type", MockPolicyDecisionPoint.TYPE,
                "authz.enabled", "true",
                // every authorization check must reach the simulated PDP
                "authz.cache.enabled", "false")));

        BeanDefinitionRegistry registry = (BeanDefinitionRegistry) context.getBeanFactory();
        registry.registerBeanDefinition(STATE_HOLDER_BEAN_NAME, new RootBeanDefinition(MockAuthzStateHolder.class));
        // Primary, and registered before auto-configurations are processed: any connector
        // declared with @ConditionalOnMissingBean(PolicyDecisionPoint.class) backs off
        RootBeanDefinition policyDecisionPoint = new RootBeanDefinition(MockPolicyDecisionPoint.class);
        policyDecisionPoint.setPrimary(true);
        registry.registerBeanDefinition(POLICY_DECISION_POINT_BEAN_NAME, policyDecisionPoint);
        registry.registerBeanDefinition(MOCK_AUTHZ_BEAN_NAME, new RootBeanDefinition(DefaultMockAuthz.class));
        ConfigurableListableBeanFactory beanFactory = context.getBeanFactory();
        registry.registerBeanDefinition(GUARD_BEAN_NAME, new RootBeanDefinition(MockAuthzGuard.class,
                () -> new MockAuthzGuard(beanFactory, allowOtherPdpBeans)));

        logger.info("Mock PDP active for this test context: real PDP connectors and the decision cache are disabled");
    }
}
