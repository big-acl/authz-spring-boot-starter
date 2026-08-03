package com.bigacl.authz.pdp.authzen;

import com.bigacl.authz.autoconfigure.AuthzAutoConfiguration;
import com.bigacl.authz.autoconfigure.AuthzProperties;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.web.reactive.function.client.WebClient;

/**
 * Auto-configuration for AuthZEN PDP connector.
 * <p>
 * Runs before {@link AuthzAutoConfiguration} so that the {@link PolicyDecisionPoint} bean
 * is registered by the time its {@code @ConditionalOnBean(PolicyDecisionPoint.class)}
 * conditions are evaluated.
 */
@AutoConfiguration(before = AuthzAutoConfiguration.class)
@ConditionalOnClass({WebClient.class})
@ConditionalOnProperty(prefix = "authz.pdp", name = "type", havingValue = "authzen")
@EnableConfigurationProperties(AuthzProperties.class)
public class AuthzenAutoConfiguration {

    private static final Logger logger = LoggerFactory.getLogger(AuthzenAutoConfiguration.class);

    @Bean
    @ConditionalOnMissingBean(PolicyDecisionPoint.class)
    public PolicyDecisionPoint authzenPolicyDecisionPoint(AuthzProperties properties) {
        AuthzProperties.AuthzenProperties authzenProps = properties.getPdp().getAuthzen();

        if (authzenProps.getBaseUrl() == null || authzenProps.getBaseUrl().isBlank()) {
            throw new IllegalStateException("authz.pdp.authzen.base-url must be configured");
        }

        logger.info("Creating AuthZEN PolicyDecisionPoint with baseUrl: {}", authzenProps.getBaseUrl());
        return new AuthzenPolicyDecisionPoint(authzenProps);
    }
}
