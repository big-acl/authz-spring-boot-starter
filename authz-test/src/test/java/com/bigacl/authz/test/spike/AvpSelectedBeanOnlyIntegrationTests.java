package com.bigacl.authz.test.spike;

import org.springframework.boot.test.context.SpringBootTest;

/**
 * AVP selected and the PDP type is not overridden. Without the back-off, the connector would fail on the missing policy store id.
 */
@SpringBootTest(properties = {"authz.pdp.type=avp"})
@SpikeMockAuthz(forcePdpType = false)
class AvpSelectedBeanOnlyIntegrationTests extends AbstractStubPdpIntegrationTests {
}
