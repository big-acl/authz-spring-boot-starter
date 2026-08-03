package com.bigacl.authz.pdp.opa;

import com.bigacl.authz.autoconfigure.AuthzAutoConfiguration;
import com.bigacl.authz.autoconfigure.AuthzPermissionEvaluator;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.access.expression.method.MethodSecurityExpressionHandler;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies that the PDP connector is auto-configured before {@link AuthzAutoConfiguration}.
 * <p>
 * Without the explicit ordering, auto-configurations are sorted by class name and
 * {@code AuthzAutoConfiguration} runs first, so its
 * {@code @ConditionalOnBean(PolicyDecisionPoint.class)} finds nothing: no
 * {@link PermissionEvaluator} is registered and Spring Security silently falls back to
 * {@code DenyAllPermissionEvaluator}, denying every {@code hasPermission(...)} expression.
 */
class OpaAutoConfigurationOrderingTests {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AuthzAutoConfiguration.class, OpaAutoConfiguration.class))
            .withPropertyValues("authz.pdp.type=opa");

    @Test
    void permissionEvaluatorIsBackedByTheOpaPdp() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(PolicyDecisionPoint.class);
            assertThat(context).getBean(PolicyDecisionPoint.class)
                    .isInstanceOf(OpaPolicyDecisionPoint.class);
            assertThat(context).getBean(PermissionEvaluator.class)
                    .isInstanceOf(AuthzPermissionEvaluator.class);
            assertThat(context).hasSingleBean(MethodSecurityExpressionHandler.class);
        });
    }

    @Test
    void noPermissionEvaluatorIsRegisteredWithoutAPdp() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(AuthzAutoConfiguration.class, OpaAutoConfiguration.class))
                .run(context -> {
                    assertThat(context).doesNotHaveBean(PolicyDecisionPoint.class);
                    assertThat(context).doesNotHaveBean(PermissionEvaluator.class);
                });
    }
}
