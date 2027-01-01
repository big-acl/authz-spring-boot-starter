package com.bigacl.authz.sample;

import com.bigacl.authz.sample.config.DocumentResourceConverter;
import com.bigacl.authz.sample.config.SecurityConfig;
import com.bigacl.authz.sample.controller.DocumentController;
import com.bigacl.authz.sample.service.DocumentService;
import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.context.AutoConfigureMockAuthz;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The same checks in a slice test. A slice does not scan the application: the configuration
 * that enables method security and the secured beans are imported explicitly.
 */
@WebMvcTest(DocumentController.class)
@Import({SecurityConfig.class, DocumentService.class, DocumentResourceConverter.class})
@AutoConfigureMockAuthz
class DocumentControllerSliceAuthzTests {

    @Autowired
    MockMvc mvc;

    @Autowired
    MockAuthz authz;

    @Test
    @WithMockUser("alice")
    void aPermittedUserGetsTheDocument() throws Exception {
        authz.when().action("read").resource("Document", "doc-001").thenPermit();

        mvc.perform(get("/api/documents/doc-001")).andExpect(status().isOk());
    }

    @Test
    @WithMockUser("bob")
    void aDeniedUserGets403() throws Exception {
        authz.when().action("read").resource("Document", "doc-001").thenDeny();

        mvc.perform(get("/api/documents/doc-001")).andExpect(status().isForbidden());
    }
}
