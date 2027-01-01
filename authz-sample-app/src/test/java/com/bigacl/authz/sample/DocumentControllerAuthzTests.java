package com.bigacl.authz.sample;

import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.WithMockPermission;
import com.bigacl.authz.test.context.AutoConfigureMockAuthz;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Authorization behaviour of the REST API, with the PDP simulated by {@code authz-test}.
 */
@SpringBootTest
@AutoConfigureMockMvc
@AutoConfigureMockAuthz
class DocumentControllerAuthzTests {

    @Autowired
    MockMvc mvc;

    @Autowired
    MockAuthz authz;

    @Test
    @WithMockUser("alice")
    @WithMockPermission(action = "read", resourceType = "Document", resourceId = "doc-001")
    void aPermittedUserGetsTheDocument() throws Exception {
        mvc.perform(get("/api/documents/doc-001"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.title").value("Public Document"));
    }

    @Test
    @WithMockUser("bob")
    void aDeniedUserGets403() throws Exception {
        authz.when().subject("bob").resource("Document", "doc-002").thenDeny();

        mvc.perform(get("/api/documents/doc-002")).andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser("bob")
    void anUnknownDocumentGets404WithoutAskingThePdp() throws Exception {
        mvc.perform(get("/api/documents/unknown")).andExpect(status().isNotFound());

        authz.verifyNoInteractions();
    }

    @Test
    void anUnauthenticatedRequestGets401AndNeverReachesThePdp() throws Exception {
        mvc.perform(get("/api/documents/doc-001")).andExpect(status().isUnauthorized());

        authz.verifyNoInteractions();
    }

    @Test
    void theSubjectComesFromTheJwt() throws Exception {
        authz.when().subject("service", "reporting").action("read").thenPermit();

        mvc.perform(get("/api/documents/doc-001")
                        .with(jwt().jwt(token -> token.subject("reporting").claim("sub_type", "service")
                                .claim("tenant_id", "acme"))))
                .andExpect(status().isOk());

        assertThat(authz.requests()).singleElement().satisfies(request -> {
            assertThat(request.subject().type()).isEqualTo("service");
            assertThat(request.subject().id()).isEqualTo("reporting");
            assertThat(request.subject().properties()).containsEntry("tenant_id", "acme");
        });
    }

    @Test
    @WithMockUser("bob")
    void theContextCarriesTheHttpRequestAndTheTenantHeader() throws Exception {
        authz.when().action("write").resource("Document", "doc-001").thenDeny();

        mvc.perform(put("/api/documents/doc-001")
                        .header("X-Tenant-ID", "acme")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"title\":\"Changed\"}"))
                .andExpect(status().isForbidden());

        assertThat(authz.requests()).singleElement().satisfies(request ->
                assertThat(request.context().values())
                        .containsEntry("tenant_id", "acme")
                        .containsEntry("http_method", "PUT")
                        .containsEntry("request_uri", "/api/documents/doc-001"));
    }
}
