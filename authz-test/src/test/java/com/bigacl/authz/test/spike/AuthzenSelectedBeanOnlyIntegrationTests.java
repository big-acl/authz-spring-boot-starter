package com.bigacl.authz.test.spike;

import org.springframework.boot.test.context.SpringBootTest;

/**
 * AuthZEN selected and the PDP type is not overridden. Without the back-off, the connector would fail on the missing base URL.
 */
@SpringBootTest(properties = {"authz.pdp.type=authzen"})
@SpikeMockAuthz(forcePdpType = false)
class AuthzenSelectedBeanOnlyIntegrationTests extends AbstractStubPdpIntegrationTests {
}
