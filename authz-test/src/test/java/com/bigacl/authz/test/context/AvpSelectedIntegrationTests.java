package com.bigacl.authz.test.context;

import org.springframework.boot.test.context.SpringBootTest;

/**
 * The application selects AVP, with no region and no credentials.
 */
@SpringBootTest(properties = "authz.pdp.type=avp")
@AutoConfigureMockAuthz
class AvpSelectedIntegrationTests extends AbstractMockAuthzIntegrationTests {
}
