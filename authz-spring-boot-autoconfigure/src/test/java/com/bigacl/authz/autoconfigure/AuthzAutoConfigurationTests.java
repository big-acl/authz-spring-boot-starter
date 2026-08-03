package com.bigacl.authz.autoconfigure;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.core.resolver.AuthzContextProvider;
import com.bigacl.authz.core.resolver.SubjectResolver;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies that {@code AuthzAutoConfiguration} degrades gracefully when its optional
 * dependencies are absent.
 * <p>
 * {@code DefaultAuthzContextProvider} references {@code HttpServletRequest} and
 * {@code JwtSubjectResolver} references {@code Jwt}; both artifacts are declared optional
 * or provided, so neither reaches consumers of {@code authz-spring-boot-starter}
 * transitively. Instantiating those beans unconditionally made the context fail to start
 * with a {@code NoClassDefFoundError}.
 */
class AuthzAutoConfigurationTests {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AuthzAutoConfiguration.class))
            .withUserConfiguration(StubPdpConfiguration.class);

    @Test
    void usesJwtAwareResolverAndServletContextProviderOnAFullClasspath() {
        runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).getBean(SubjectResolver.class).isInstanceOf(JwtSubjectResolver.class);
            assertThat(context).getBean(AuthzContextProvider.class)
                    .isInstanceOf(DefaultAuthzContextProvider.class);
            assertThat(context).getBean(PermissionEvaluator.class)
                    .isInstanceOf(AuthzPermissionEvaluator.class);
        });
    }

    @Test
    void startsWithoutOAuth2OnTheClasspath() {
        runner.withClassLoader(new FilteredClassLoader(Jwt.class))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).getBean(SubjectResolver.class)
                            .isExactlyInstanceOf(DefaultSubjectResolver.class);
                    assertThat(context).hasSingleBean(PermissionEvaluator.class);
                });
    }

    @Test
    void startsWithoutTheServletApiOnTheClasspath() {
        runner.withClassLoader(new FilteredClassLoader(HttpServletRequest.class))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean(AuthzContextProvider.class);
                    assertThat(context).hasSingleBean(PermissionEvaluator.class);
                });
    }

    @Test
    void startsWithNeitherOAuth2NorTheServletApi() {
        runner.withClassLoader(new FilteredClassLoader(Jwt.class, HttpServletRequest.class))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).getBean(SubjectResolver.class)
                            .isExactlyInstanceOf(DefaultSubjectResolver.class);
                    assertThat(context).doesNotHaveBean(AuthzContextProvider.class);
                    assertThat(context).hasSingleBean(PermissionEvaluator.class);
                });
    }

    @Configuration(proxyBeanMethods = false)
    static class StubPdpConfiguration {

        @Bean
        PolicyDecisionPoint policyDecisionPoint() {
            return new PolicyDecisionPoint() {

                @Override
                public AuthzResponse evaluate(AuthzRequest request) {
                    return AuthzResponse.permit();
                }

                @Override
                public String getType() {
                    return "stub";
                }
            };
        }
    }
}
