package com.bigacl.authz.test.thirdparty;

import com.bigacl.authz.autoconfigure.AuthzAutoConfiguration;
import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * Stands for a connector published outside this project. Kept out of the package scanned by
 * the fixture application: it must only be processed as an auto-configuration.
 */
@AutoConfiguration(before = AuthzAutoConfiguration.class)
public class ThirdPartyConnectorAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(PolicyDecisionPoint.class)
    PolicyDecisionPoint thirdPartyPolicyDecisionPoint() {
        return new PolicyDecisionPoint() {

            @Override
            public AuthzResponse evaluate(AuthzRequest request) {
                throw new AssertionError("a real PDP was called from a test");
            }

            @Override
            public String getType() {
                return "third-party";
            }
        };
    }
}
