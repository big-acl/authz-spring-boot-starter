package com.bigacl.authz.test.context;

import com.bigacl.authz.autoconfigure.AuthzPermissionEvaluator;
import com.bigacl.authz.core.cache.AuthzCacheProvider;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.MockPolicyDecisionPoint;
import com.bigacl.authz.test.context.MockAuthzGuardTests.OtherPdp;
import com.bigacl.authz.test.context.app.FixtureDocumentController;
import com.bigacl.authz.test.context.app.FixtureDocumentService;
import com.bigacl.authz.test.context.app.FixtureSecurityConfiguration;
import com.bigacl.authz.test.internal.MockAuthzStateHolder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.access.expression.DenyAllPermissionEvaluator;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.test.context.TestContextManager;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

/**
 * The guard wired into real test contexts. The nested classes are test classes as an
 * application would write them; their context is built by the Spring TestContext framework.
 */
@ExtendWith(OutputCaptureExtension.class)
class StartupGuardIntegrationTests {

    @TestConfiguration(proxyBeanMethods = false)
    static class UnconditionalPdpConfiguration {

        @Bean
        PolicyDecisionPoint legacyPdp() {
            return new OtherPdp();
        }
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class CustomEvaluatorConfiguration {

        @Bean
        PermissionEvaluator customEvaluator() {
            return new DenyAllPermissionEvaluator();
        }
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class CustomCacheConfiguration {

        @Bean
        AuthzCacheProvider applicationCache() {
            return mock(AuthzCacheProvider.class);
        }
    }

    @SpringBootTest
    @AutoConfigureMockAuthz
    @Import(UnconditionalPdpConfiguration.class)
    static class WithAnotherPdp {
    }

    @SpringBootTest
    @AutoConfigureMockAuthz(allowOtherPdpBeans = true)
    @Import(UnconditionalPdpConfiguration.class)
    static class WithAnotherPdpAllowed {
    }

    @SpringBootTest
    @AutoConfigureMockAuthz
    @Import(CustomEvaluatorConfiguration.class)
    static class WithACustomEvaluator {
    }

    @SpringBootTest
    @AutoConfigureMockAuthz
    @Import(CustomCacheConfiguration.class)
    static class WithACustomCache {
    }

    @SpringBootTest
    @AutoConfigureMockAuthz
    static class Regular {
    }

    @WebMvcTest(FixtureDocumentController.class)
    @Import({FixtureSecurityConfiguration.class, FixtureDocumentService.class})
    @AutoConfigureMockAuthz
    static class RegularSlice {
    }

    @Test
    void anUnconditionalPolicyDecisionPointFailsContextStartUp() {
        assertThatThrownBy(() -> contextOf(WithAnotherPdp.class))
                .rootCause()
                .isInstanceOf(IllegalStateException.class)
                .hasMessageStartingWith("authz-test: the test context contains a PolicyDecisionPoint bean other than"
                        + " the mock: 'legacyPdp' (" + OtherPdp.class.getName() + ").")
                .hasMessageContaining("allowOtherPdpBeans = true");
    }

    @Test
    void whenAllowedTheContextStartsWithAWarningAndThePepUsesTheMock(CapturedOutput output) {
        ApplicationContext context = contextOf(WithAnotherPdpAllowed.class);

        assertThat(output).contains("WARN").contains("PolicyDecisionPoint bean other than the mock: 'legacyPdp'");
        assertThat(context.getBeansOfType(PolicyDecisionPoint.class)).containsOnlyKeys("legacyPdp", "mockPolicyDecisionPoint");
        assertThat(context.getBean(PolicyDecisionPoint.class)).isInstanceOf(MockPolicyDecisionPoint.class);

        MockAuthzStateHolder holder = context.getBean(MockAuthzStateHolder.class);
        holder.begin();
        try {
            context.getBean(MockAuthz.class).when().action("read").resource("Document", "1").thenPermit();
            PermissionEvaluator evaluator = context.getBean(PermissionEvaluator.class);
            TestingAuthenticationToken alice = new TestingAuthenticationToken("alice", "n/a", "ROLE_USER");

            // the other PDP throws when called
            assertThat(evaluator.hasPermission(alice, "1", "Document", "read")).isTrue();
            assertThat(evaluator.hasPermission(alice, "2", "Document", "read")).isFalse();
        } finally {
            holder.end();
        }
    }

    @Test
    void aCustomPermissionEvaluatorFailsContextStartUp() {
        assertThatThrownBy(() -> contextOf(WithACustomEvaluator.class))
                .rootCause()
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("authz-test: the test context has no AuthzPermissionEvaluator, so hasPermission()"
                        + " expressions would not reach the simulated PDP. Another PermissionEvaluator bean is"
                        + " declared and takes its place: 'customEvaluator' ("
                        + DenyAllPermissionEvaluator.class.getName() + ").");
    }

    @Test
    void aCustomDecisionCacheFailsContextStartUp() {
        assertThatThrownBy(() -> contextOf(WithACustomCache.class))
                .rootCause()
                .isInstanceOf(IllegalStateException.class)
                .hasMessageStartingWith("authz-test: the test context contains an AuthzCacheProvider bean:"
                        + " 'applicationCache' (");
    }

    @Test
    void regularContextsStart() {
        assertThat(contextOf(Regular.class).getBean(PermissionEvaluator.class))
                .isInstanceOf(AuthzPermissionEvaluator.class);
        assertThat(contextOf(RegularSlice.class).getBean(PermissionEvaluator.class))
                .isInstanceOf(AuthzPermissionEvaluator.class);
    }

    private static ApplicationContext contextOf(Class<?> testClass) {
        return new TestContextManager(testClass).getTestContext().getApplicationContext();
    }
}
