package com.bigacl.authz.test.context;

import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.test.thirdparty.ThirdPartyConnectorAutoConfiguration;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Baseline for {@link ThirdPartyConnectorIntegrationTests}: without the opt-in, the
 * third-party connector does register its PDP.
 */
@SpringBootTest
@ImportAutoConfiguration(ThirdPartyConnectorAutoConfiguration.class)
class ThirdPartyConnectorWithoutOptInTests {

    @Autowired
    ApplicationContext context;

    @Test
    void theConnectorRegistersItsPolicyDecisionPoint() {
        assertThat(context.getBeansOfType(PolicyDecisionPoint.class)).containsOnlyKeys("thirdPartyPolicyDecisionPoint");
    }
}
