package com.bigacl.authz.test.context;

import org.springframework.test.context.ContextConfigurationAttributes;
import org.springframework.test.context.ContextCustomizer;
import org.springframework.test.context.ContextCustomizerFactory;
import org.springframework.test.context.TestContextAnnotationUtils;

import java.util.List;

/**
 * Customizes the context of the test classes that opt in with {@link AutoConfigureMockAuthz},
 * and of no other.
 */
final class MockAuthzContextCustomizerFactory implements ContextCustomizerFactory {

    @Override
    public ContextCustomizer createContextCustomizer(Class<?> testClass,
            List<ContextConfigurationAttributes> configAttributes) {
        // Also looks at superclasses, enclosing classes of @Nested tests and meta-annotations
        AutoConfigureMockAuthz annotation = TestContextAnnotationUtils.findMergedAnnotation(
                testClass, AutoConfigureMockAuthz.class);
        return annotation != null ? new MockAuthzContextCustomizer(annotation.allowOtherPdpBeans()) : null;
    }
}
