package com.bigacl.authz.test.context;

import org.springframework.boot.test.context.SpringBootTest;

/**
 * The application selects AuthZEN, with no base URL.
 */
@SpringBootTest(properties = "authz.pdp.type=authzen")
@AutoConfigureMockAuthz
class AuthzenSelectedIntegrationTests extends AbstractMockAuthzIntegrationTests {
}
