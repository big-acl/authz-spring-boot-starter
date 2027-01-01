package com.bigacl.authz.test.context;

import org.springframework.boot.test.context.SpringBootTest;

/**
 * The test itself sets the three properties the module forces: they do not win.
 */
@SpringBootTest(properties = {"authz.pdp.type=opa", "authz.pdp.opa.url=http://localhost:1", "authz.enabled=false", "authz.cache.enabled=true"})
@AutoConfigureMockAuthz
class ContradictingPropertiesIntegrationTests extends AbstractMockAuthzIntegrationTests {
}
