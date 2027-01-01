package com.bigacl.authz.test.spike;

import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.security.access.PermissionEvaluator;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Without the opt-in annotation the context is left alone, although the customizer factory
 * is on the classpath.
 */
@SpringBootTest
class NotActivatedIntegrationTests {

    @Autowired
    ApplicationContext context;

    @Autowired
    ConfigurableEnvironment environment;

    @Test
    void noStubAndNoPropertyOverride() {
        assertThat(context.getBeansOfType(PolicyDecisionPoint.class)).isEmpty();
        assertThat(context.getBeansOfType(PermissionEvaluator.class)).isEmpty();
        assertThat(environment.getProperty("authz.pdp.type")).isNull();
        assertThat(environment.getPropertySources().contains("spikeMockAuthz")).isFalse();
    }
}
