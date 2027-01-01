package com.bigacl.authz.test.context;

import com.bigacl.authz.test.thirdparty.ThirdPartyConnectorAutoConfiguration;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;

/**
 * A connector this module knows nothing about, which ignores {@code authz.pdp.type}: it is
 * held back by the presence of the mock bean alone.
 */
@SpringBootTest
@AutoConfigureMockAuthz
@ImportAutoConfiguration(ThirdPartyConnectorAutoConfiguration.class)
class ThirdPartyConnectorIntegrationTests extends AbstractMockAuthzIntegrationTests {
}
