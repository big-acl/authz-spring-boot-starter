package com.bigacl.authz.test.spike;

import org.springframework.boot.test.context.SpringBootTest;

/**
 * The application selects AuthZEN, with no base URL.
 */
@SpringBootTest(properties = {"authz.pdp.type=authzen"})
@SpikeMockAuthz
class AuthzenSelectedIntegrationTests extends AbstractStubPdpIntegrationTests {
}
