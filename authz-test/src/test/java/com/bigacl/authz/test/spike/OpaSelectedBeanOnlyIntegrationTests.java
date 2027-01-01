package com.bigacl.authz.test.spike;

import org.springframework.boot.test.context.SpringBootTest;

/**
 * OPA selected and the PDP type is not overridden: the connector auto-configuration runs and must back off because the stub bean is already registered.
 */
@SpringBootTest(properties = {"authz.pdp.type=opa", "authz.pdp.opa.url=http://localhost:1"})
@SpikeMockAuthz(forcePdpType = false)
class OpaSelectedBeanOnlyIntegrationTests extends AbstractStubPdpIntegrationTests {
}
