package com.bigacl.authz.autoconfigure;

import com.bigacl.authz.core.cache.AuthzCacheProvider;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.core.resolver.AuthzContextProvider;
import com.bigacl.authz.core.resolver.ResourceConverter;
import com.bigacl.authz.core.resolver.SubjectResolver;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.access.expression.method.DefaultMethodSecurityExpressionHandler;
import org.springframework.security.access.expression.method.MethodSecurityExpressionHandler;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

import java.util.Comparator;
import java.util.List;

/**
 * Auto-configuration for AuthZ PEP.
 * Automatically configures Spring Security integration when a PDP bean is available.
 */
@AutoConfiguration
@ConditionalOnClass({EnableMethodSecurity.class, PermissionEvaluator.class})
@ConditionalOnProperty(prefix = "authz", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(AuthzProperties.class)
public class AuthzAutoConfiguration {

    private static final Logger logger = LoggerFactory.getLogger(AuthzAutoConfiguration.class);

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnBean(PolicyDecisionPoint.class)
    public PermissionEvaluator authzPermissionEvaluator(
            PolicyDecisionPoint pdp,
            SubjectResolver subjectResolver,
            ObjectProvider<ResourceConverter> resourceConverters,
            ObjectProvider<AuthzContextProvider> contextProvider,
            ObjectProvider<AuthzCacheProvider> cacheProvider,
            AuthzProperties properties) {

        List<ResourceConverter> converters = resourceConverters.orderedStream()
                .sorted(Comparator.comparingInt(ResourceConverter::getPriority).reversed())
                .toList();

        logger.info("Creating AuthzPermissionEvaluator with PDP type: {}, {} resource converters, cache: {}",
                pdp.getType(),
                converters.size(),
                cacheProvider.getIfAvailable() != null ? "enabled" : "disabled");

        return new AuthzPermissionEvaluator(
                pdp,
                subjectResolver,
                converters,
                contextProvider.getIfAvailable(),
                cacheProvider.getIfAvailable(),
                properties
        );
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnBean(PermissionEvaluator.class)
    public MethodSecurityExpressionHandler methodSecurityExpressionHandler(PermissionEvaluator permissionEvaluator) {
        DefaultMethodSecurityExpressionHandler handler = new DefaultMethodSecurityExpressionHandler();
        handler.setPermissionEvaluator(permissionEvaluator);
        logger.info("Configured MethodSecurityExpressionHandler with AuthZ PermissionEvaluator");
        return handler;
    }

    /**
     * Subject resolution backed by JWT claims, when the OAuth2 resource server is available.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = {
            "org.springframework.security.oauth2.jwt.Jwt",
            "org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken"
    })
    static class JwtSubjectResolverConfiguration {

        @Bean
        @ConditionalOnMissingBean
        public SubjectResolver subjectResolver(AuthzProperties properties) {
            logger.info("Creating JWT-aware SubjectResolver with type: {}", properties.getSubject().getDefaultType());
            return new JwtSubjectResolver(properties.getSubject().getDefaultType());
        }
    }

    /**
     * Subject resolution without OAuth2 on the classpath.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnMissingClass("org.springframework.security.oauth2.jwt.Jwt")
    static class DefaultSubjectResolverConfiguration {

        @Bean
        @ConditionalOnMissingBean
        public SubjectResolver subjectResolver(AuthzProperties properties) {
            logger.info("Creating default SubjectResolver with type: {}", properties.getSubject().getDefaultType());
            return new DefaultSubjectResolver(properties.getSubject().getDefaultType());
        }
    }

    /**
     * HTTP request context, only available in a Servlet application.
     * Without it the evaluator falls back to an empty {@code AuthzContext}.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = {
            "jakarta.servlet.http.HttpServletRequest",
            "org.springframework.web.context.request.RequestContextHolder"
    })
    static class ServletContextProviderConfiguration {

        @Bean
        @ConditionalOnMissingBean
        public AuthzContextProvider authzContextProvider() {
            logger.info("Creating default AuthzContextProvider");
            return new DefaultAuthzContextProvider();
        }
    }

    /**
     * Cache configuration.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "com.github.benmanes.caffeine.cache.Caffeine")
    @ConditionalOnProperty(prefix = "authz.cache", name = "enabled", havingValue = "true", matchIfMissing = true)
    static class CacheConfiguration {

        @Bean
        @ConditionalOnMissingBean
        public AuthzCacheProvider authzCacheProvider(AuthzProperties properties) {
            AuthzProperties.CacheProperties cacheProps = properties.getCache();
            logger.info("Creating Caffeine cache with TTL: {}, maxSize: {}", cacheProps.getTtl(), cacheProps.getMaxSize());
            return new CaffeineAuthzCacheProvider(cacheProps.getTtl(), cacheProps.getMaxSize(),
                    cacheProps.getIgnoredContextKeys());
        }
    }
}
