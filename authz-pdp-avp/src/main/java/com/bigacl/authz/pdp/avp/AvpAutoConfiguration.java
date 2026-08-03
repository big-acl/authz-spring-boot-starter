package com.bigacl.authz.pdp.avp;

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
import software.amazon.awssdk.services.verifiedpermissions.VerifiedPermissionsClient;

/**
 * Auto-configuration for Amazon Verified Permissions PDP connector.
 * <p>
 * Runs before {@link AuthzAutoConfiguration} so that the {@link PolicyDecisionPoint} bean
 * is registered by the time its {@code @ConditionalOnBean(PolicyDecisionPoint.class)}
 * conditions are evaluated.
 */
@AutoConfiguration(before = AuthzAutoConfiguration.class)
@ConditionalOnClass({VerifiedPermissionsClient.class})
@ConditionalOnProperty(prefix = "authz.pdp", name = "type", havingValue = "avp")
@EnableConfigurationProperties(AuthzProperties.class)
public class AvpAutoConfiguration {

    private static final Logger logger = LoggerFactory.getLogger(AvpAutoConfiguration.class);

    @Bean
    @ConditionalOnMissingBean(PolicyDecisionPoint.class)
    public PolicyDecisionPoint avpPolicyDecisionPoint(AuthzProperties properties) {
        AuthzProperties.AvpProperties avpProps = properties.getPdp().getAvp();

        if (avpProps.getPolicyStoreId() == null || avpProps.getPolicyStoreId().isBlank()) {
            throw new IllegalStateException("authz.pdp.avp.policy-store-id must be configured");
        }

        logger.info("Creating AVP PolicyDecisionPoint with policyStoreId: {}, region: {}",
                avpProps.getPolicyStoreId(), avpProps.getRegion());
        return new AvpPolicyDecisionPoint(avpProps);
    }
}
