package com.bigacl.authz.pdp.opa;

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
 * Auto-configuration for Open Policy Agent PDP connector.
 * <p>
 * Runs before {@link AuthzAutoConfiguration} so that the {@link PolicyDecisionPoint} bean
 * is registered by the time its {@code @ConditionalOnBean(PolicyDecisionPoint.class)}
 * conditions are evaluated.
 */
@AutoConfiguration(before = AuthzAutoConfiguration.class)
@ConditionalOnClass({WebClient.class})
@ConditionalOnProperty(prefix = "authz.pdp", name = "type", havingValue = "opa")
@EnableConfigurationProperties(AuthzProperties.class)
public class OpaAutoConfiguration {

    private static final Logger logger = LoggerFactory.getLogger(OpaAutoConfiguration.class);

    @Bean
    @ConditionalOnMissingBean(PolicyDecisionPoint.class)
    public PolicyDecisionPoint opaPolicyDecisionPoint(AuthzProperties properties) {
        AuthzProperties.OpaProperties opaProps = properties.getPdp().getOpa();

        if (opaProps.getUrl() == null || opaProps.getUrl().isBlank()) {
            throw new IllegalStateException("authz.pdp.opa.url must be configured");
        }

        logger.info("Creating OPA PolicyDecisionPoint with url: {}, policyPath: {}",
                opaProps.getUrl(), opaProps.getPolicyPath());
        return new OpaPolicyDecisionPoint(opaProps);
    }
}
