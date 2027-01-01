package com.bigacl.authz.test.spike;

import com.bigacl.authz.autoconfigure.AuthzPermissionEvaluator;
import com.bigacl.authz.test.spike.app.FixtureDocumentController;
import com.bigacl.authz.test.spike.app.FixtureDocumentService;
import com.bigacl.authz.test.spike.app.FixtureSecurityConfiguration;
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
 * {@code AuthzAutoConfiguration} is not part of the {@code @WebMvcTest} slice: it has to be
 * brought in by the opt-in annotation.
 */
@WebMvcTest(FixtureDocumentController.class)
@Import({FixtureSecurityConfiguration.class, FixtureDocumentService.class})
@SpikeMockAuthz
class WebMvcSliceIntegrationTests {

    @Autowired
    MockMvc mvc;

    @Autowired
    ApplicationContext context;

    @Autowired
    StubPolicyDecisionPoint pdp;

    @BeforeEach
    void reset() {
        pdp.requests.clear();
        pdp.decision = true;
    }

    @Test
    void theRealPermissionEvaluatorIsWired() {
        assertThat(context.getBean(PermissionEvaluator.class)).isInstanceOf(AuthzPermissionEvaluator.class);
    }

    @Test
    @WithMockUser("alice")
    void aPermitLetsTheRequestThrough() throws Exception {
        mvc.perform(get("/documents/42"))
                .andExpect(status().isOk())
                .andExpect(content().string("document content"));

        assertThat(pdp.requests).hasSize(1);
    }

    @Test
    @WithMockUser("alice")
    void aDenyIsAnsweredWith403() throws Exception {
        pdp.decision = false;

        mvc.perform(get("/documents/42")).andExpect(status().isForbidden());
    }
}
