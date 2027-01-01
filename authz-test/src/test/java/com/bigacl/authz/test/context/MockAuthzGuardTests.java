package com.bigacl.authz.test.context;

import com.bigacl.authz.autoconfigure.AuthzPermissionEvaluator;
import com.bigacl.authz.autoconfigure.AuthzProperties;
import com.bigacl.authz.autoconfigure.DefaultSubjectResolver;
import com.bigacl.authz.core.cache.AuthzCacheProvider;
import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.test.MockPolicyDecisionPoint;
import com.bigacl.authz.test.internal.MockAuthzStateHolder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.access.expression.DenyAllPermissionEvaluator;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.mockito.Mockito.mock;

/**
 * The guard on its own, with the exact text of its messages.
 */
@ExtendWith(OutputCaptureExtension.class)
class MockAuthzGuardTests {

    private final MockPolicyDecisionPoint mockPdp = new MockPolicyDecisionPoint(new MockAuthzStateHolder());

    private final StaticListableBeanFactory beans = new StaticListableBeanFactory();

    MockAuthzGuardTests() {
        beans.addBean("mockPolicyDecisionPoint", mockPdp);
    }

    @Test
    void aRegularContextPassesSilently(CapturedOutput output) {
        beans.addBean("authzPermissionEvaluator", realEvaluator());

        assertThatCode(() -> guard(false).afterSingletonsInstantiated()).doesNotThrowAnyException();
        assertThatCode(() -> guard(true).afterSingletonsInstantiated()).doesNotThrowAnyException();
        assertThat(output).doesNotContain("authz-test");
    }

    @Test
    void anotherPolicyDecisionPointFailsStartUpAndIsNamed() {
        beans.addBean("authzPermissionEvaluator", realEvaluator());
        beans.addBean("legacyPdp", new OtherPdp());

        assertThatIllegalStateException().isThrownBy(() -> guard(false).afterSingletonsInstantiated()).withMessage(
                "authz-test: the test context contains a PolicyDecisionPoint bean other than the mock: 'legacyPdp' ("
                        + OtherPdp.class.getName() + "). Code that injects one of them would call it instead of the"
                        + " simulated PDP. Keep such beans out of the test context, or accept them with"
                        + " @AutoConfigureMockAuthz(allowOtherPdpBeans = true): the mock stays the primary bean.");
    }

    @Test
    void severalOtherPolicyDecisionPointsAreAllNamed() {
        beans.addBean("authzPermissionEvaluator", realEvaluator());
        beans.addBean("zPdp", new OtherPdp());
        beans.addBean("aPdp", new OtherPdp());

        assertThatIllegalStateException().isThrownBy(() -> guard(false).afterSingletonsInstantiated())
                .withMessageStartingWith("authz-test: the test context contains 2 PolicyDecisionPoint beans other than"
                        + " the mock: 'aPdp' (" + OtherPdp.class.getName() + "), 'zPdp' (");
    }

    @Test
    void anotherPolicyDecisionPointIsOnlyAWarningWhenAllowed(CapturedOutput output) {
        beans.addBean("authzPermissionEvaluator", realEvaluator());
        beans.addBean("legacyPdp", new OtherPdp());

        assertThatCode(() -> guard(true).afterSingletonsInstantiated()).doesNotThrowAnyException();

        assertThat(output).contains("WARN").contains(
                "authz-test: the test context contains a PolicyDecisionPoint bean other than the mock: 'legacyPdp' ("
                        + OtherPdp.class.getName() + "). Accepted by allowOtherPdpBeans = true: the mock is the"
                        + " primary bean and the PEP uses it.");
    }

    @Test
    void aMissingPermissionEvaluatorFailsStartUp() {
        assertThatIllegalStateException().isThrownBy(() -> guard(false).afterSingletonsInstantiated()).withMessage(
                "authz-test: the test context has no AuthzPermissionEvaluator, so hasPermission() expressions would"
                        + " not reach the simulated PDP. Usual cause: Spring Security's method-security support"
                        + " (spring-security-config) is not on the classpath.");
    }

    @Test
    void anotherPermissionEvaluatorFailsStartUpAndIsNamed() {
        beans.addBean("customEvaluator", new DenyAllPermissionEvaluator());

        assertThatIllegalStateException().isThrownBy(() -> guard(false).afterSingletonsInstantiated()).withMessage(
                "authz-test: the test context has no AuthzPermissionEvaluator, so hasPermission() expressions would"
                        + " not reach the simulated PDP. Another PermissionEvaluator bean is declared and takes its"
                        + " place: 'customEvaluator' (" + DenyAllPermissionEvaluator.class.getName() + ").");
    }

    @Test
    void aDecisionCacheFailsStartUpAndIsNamed() {
        beans.addBean("authzPermissionEvaluator", realEvaluator());
        AuthzCacheProvider cache = mock(AuthzCacheProvider.class);
        beans.addBean("applicationCache", cache);

        assertThatIllegalStateException().isThrownBy(() -> guard(false).afterSingletonsInstantiated()).withMessage(
                "authz-test: the test context contains an AuthzCacheProvider bean: 'applicationCache' ("
                        + cache.getClass().getName() + "). Decisions served from a cache would bypass the simulated"
                        + " PDP, and could be shared between tests. Keep it out of the contexts that use"
                        + " @AutoConfigureMockAuthz.");
    }

    @Test
    void allowingOtherPdpBeansDoesNotRelaxTheOtherChecks() {
        beans.addBean("legacyPdp", new OtherPdp());
        beans.addBean("applicationCache", mock(AuthzCacheProvider.class));

        assertThatIllegalStateException().isThrownBy(() -> guard(true).afterSingletonsInstantiated())
                .withMessageContaining("has no AuthzPermissionEvaluator")
                .withMessageContaining("\nauthz-test: the test context contains an AuthzCacheProvider bean")
                .withMessageNotContaining("PolicyDecisionPoint bean other than the mock");
    }

    private MockAuthzGuard guard(boolean allowOtherPdpBeans) {
        return new MockAuthzGuard(beans, allowOtherPdpBeans);
    }

    private PermissionEvaluator realEvaluator() {
        return new AuthzPermissionEvaluator(mockPdp, new DefaultSubjectResolver("user"), List.of(), null, null,
                new AuthzProperties());
    }

    static class OtherPdp implements PolicyDecisionPoint {

        @Override
        public AuthzResponse evaluate(AuthzRequest request) {
            throw new AssertionError("a real PDP was called from a test");
        }

        @Override
        public String getType() {
            return "other";
        }
    }
}
