package com.bigacl.authz.test.spike;

import org.springframework.boot.test.context.SpringBootTest;

/**
 * The application selects AVP, with no policy store, region or credentials.
 */
@SpringBootTest(properties = {"authz.pdp.type=avp"})
@SpikeMockAuthz
class AvpSelectedIntegrationTests extends AbstractStubPdpIntegrationTests {
}
