package com.bigacl.authz.test.spike;

import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.test.context.ContextConfigurationAttributes;
import org.springframework.test.context.ContextCustomizer;
import org.springframework.test.context.ContextCustomizerFactory;
import org.springframework.test.context.MergedContextConfiguration;
import org.springframework.test.context.TestContextAnnotationUtils;

import java.util.List;
import java.util.Map;

/**
 * Integration check only: registers the stub PDP before the context is refreshed, that is
 * before auto-configuration conditions are evaluated.
 */
class SpikeContextCustomizerFactory implements ContextCustomizerFactory {

    @Override
    public ContextCustomizer createContextCustomizer(Class<?> testClass,
            List<ContextConfigurationAttributes> configAttributes) {
        SpikeMockAuthz annotation = TestContextAnnotationUtils.findMergedAnnotation(testClass, SpikeMockAuthz.class);
        return annotation != null ? new SpikeContextCustomizer(annotation.forcePdpType()) : null;
    }

    /**
     * A record, so that two test classes with the same settings share one cached context.
     */
    record SpikeContextCustomizer(boolean forcePdpType) implements ContextCustomizer {

        @Override
        public void customizeContext(ConfigurableApplicationContext context, MergedContextConfiguration mergedConfig) {
            if (forcePdpType) {
                context.getEnvironment().getPropertySources().addFirst(
                        new MapPropertySource("spikeMockAuthz", Map.of("authz.pdp.type", "mock")));
            }
            RootBeanDefinition definition = new RootBeanDefinition(StubPolicyDecisionPoint.class);
            definition.setPrimary(true);
            ((BeanDefinitionRegistry) context.getBeanFactory())
                    .registerBeanDefinition("stubPolicyDecisionPoint", definition);
        }
    }
}
