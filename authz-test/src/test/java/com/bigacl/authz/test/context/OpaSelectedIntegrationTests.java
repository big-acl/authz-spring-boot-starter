package com.bigacl.authz.test.context;

import org.springframework.boot.test.context.SpringBootTest;

/**
 * The application selects OPA, with an unreachable URL.
 */
@SpringBootTest(properties = {"authz.pdp.type=opa", "authz.pdp.opa.url=http://localhost:1"})
@AutoConfigureMockAuthz
class OpaSelectedIntegrationTests extends AbstractMockAuthzIntegrationTests {
}
