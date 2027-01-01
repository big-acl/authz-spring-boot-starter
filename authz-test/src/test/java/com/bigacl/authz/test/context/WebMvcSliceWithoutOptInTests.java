package com.bigacl.authz.test.context;

import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.test.context.app.FixtureDocumentController;
import com.bigacl.authz.test.context.app.FixtureDocumentService;
import com.bigacl.authz.test.context.app.FixtureSecurityConfiguration;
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
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Baseline: the same slice without the opt-in annotation has no PEP, so every
 * {@code hasPermission()} is denied.
 */
@WebMvcTest(FixtureDocumentController.class)
@Import({FixtureSecurityConfiguration.class, FixtureDocumentService.class})
class WebMvcSliceWithoutOptInTests {

    @Autowired
    MockMvc mvc;

    @Autowired
    ApplicationContext context;

    @Test
    void nothingIsRegistered() {
        assertThat(context.getBeansOfType(PolicyDecisionPoint.class)).isEmpty();
        assertThat(context.getBeansOfType(PermissionEvaluator.class)).isEmpty();
    }

    @Test
    @WithMockUser("alice")
    void hasPermissionIsDenied() throws Exception {
        mvc.perform(get("/documents/42")).andExpect(status().isForbidden());
    }
}
