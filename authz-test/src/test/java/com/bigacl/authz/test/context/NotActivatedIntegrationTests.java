package com.bigacl.authz.test.context;

import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.internal.MockAuthzStateHolder;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.security.access.PermissionEvaluator;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Without the opt-in annotation the context is left alone, although the module is on the
 * classpath.
 */
@SpringBootTest
class NotActivatedIntegrationTests {

    @Autowired
    ApplicationContext context;

    @Autowired
    ConfigurableEnvironment environment;

    @Test
    void noBeanAndNoPropertyOverride() {
        assertThat(context.getBeansOfType(PolicyDecisionPoint.class)).isEmpty();
        assertThat(context.getBeansOfType(PermissionEvaluator.class)).isEmpty();
        assertThat(context.getBeansOfType(MockAuthz.class)).isEmpty();
        assertThat(context.getBeansOfType(MockAuthzStateHolder.class)).isEmpty();
        assertThat(environment.getProperty("authz.pdp.type")).isNull();
        assertThat(environment.getProperty("authz.enabled")).isNull();
        assertThat(environment.getProperty("authz.cache.enabled")).isNull();
        assertThat(environment.getPropertySources().contains(MockAuthzContextCustomizer.PROPERTY_SOURCE_NAME)).isFalse();
    }
}
