package com.bigacl.authz.test.context;

import com.bigacl.authz.autoconfigure.AuthzPermissionEvaluator;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.MockPolicyDecisionPoint;
import com.bigacl.authz.test.context.app.FixtureDocumentController;
import com.bigacl.authz.test.context.app.FixtureDocumentService;
import com.bigacl.authz.test.context.app.FixtureSecurityConfiguration;
import com.bigacl.authz.test.internal.MockAuthzStateHolder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * {@code AuthzAutoConfiguration} is not part of the {@code @WebMvcTest} slice: the opt-in
 * annotation brings it in. The security configuration is imported by the test, as an
 * application would do.
 */
@WebMvcTest(FixtureDocumentController.class)
@Import({FixtureSecurityConfiguration.class, FixtureDocumentService.class})
@AutoConfigureMockAuthz
class WebMvcSliceIntegrationTests {

    @Autowired
    MockMvc mvc;

    @Autowired
    ApplicationContext context;

    @Autowired
    MockAuthz authz;

    @Autowired
    MockAuthzStateHolder holder;

    // Done by hand until the test lifecycle of the module takes care of it
    @BeforeEach
    void beginTest() {
        holder.begin();
    }

    @AfterEach
    void endTest() {
        holder.end();
    }

    @Test
    void theRealPermissionEvaluatorIsWiredToTheMock() {
        assertThat(context.getBean(PermissionEvaluator.class)).isInstanceOf(AuthzPermissionEvaluator.class);
        assertThat(context.getBean(PolicyDecisionPoint.class)).isInstanceOf(MockPolicyDecisionPoint.class);
    }

    @Test
    @WithMockUser("alice")
    void aPermitRuleLetsTheRequestThrough() throws Exception {
        authz.when().subject("alice").action("read").resource("Document", "42").thenPermit();

        mvc.perform(get("/documents/42"))
                .andExpect(status().isOk())
                .andExpect(content().string("document content"));

        authz.verify().resource("Document", "42").once();
    }

    @Test
    @WithMockUser("alice")
    void aDenyRuleIsAnsweredWith403() throws Exception {
        authz.when().resource("Document").thenDeny();

        mvc.perform(get("/documents/42")).andExpect(status().isForbidden());

        authz.verify().resource("Document", "42").once();
    }

    @Test
    void anUnauthenticatedRequestNeverReachesThePdp() throws Exception {
        authz.permitAll();

        mvc.perform(get("/documents/42")).andExpect(status().isUnauthorized());

        authz.verifyNoInteractions();
    }
}
