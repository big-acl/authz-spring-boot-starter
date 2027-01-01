package com.bigacl.authz.sample;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.sample.service.DocumentService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.test.context.support.WithMockUser;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Verifies what the sample application sends to the PDP, with the PDP replaced by a stub.
 */
@SpringBootTest(properties = "authz.cache.enabled=false")
class DocumentServiceAuthorizationTests {

    @Autowired
    private DocumentService documentService;

    @Autowired
    private RecordingPdp pdp;

    @BeforeEach
    void reset() {
        pdp.requests.clear();
        pdp.decision = true;
    }

    @Test
    @WithMockUser("bob")
    void findByIdSendsTheDocumentAndItsPropertiesToThePdp() {
        assertThat(documentService.findById("doc-002")).isPresent();

        assertThat(pdp.requests).singleElement().satisfies(request -> {
            assertThat(request.subject().id()).isEqualTo("bob");
            assertThat(request.action().name()).isEqualTo("read");
            assertThat(request.resource().type()).isEqualTo("Document");
            assertThat(request.resource().id()).isEqualTo("doc-002");
            assertThat(request.resource().properties())
                    .containsEntry("owner_id", "alice")
                    .containsEntry("confidential", true);
        });
    }

    @Test
    @WithMockUser("bob")
    void findByIdIsDeniedWhenThePdpDenies() {
        pdp.decision = false;

        assertThatThrownBy(() -> documentService.findById("doc-002"))
                .isInstanceOf(AccessDeniedException.class);
    }

    @Test
    @WithMockUser("bob")
    void findByIdLetsAnEmptyResultThroughWithoutAskingThePdp() {
        assertThat(documentService.findById("unknown")).isEmpty();

        assertThat(pdp.requests).isEmpty();
    }

    @TestConfiguration
    static class StubPdpConfiguration {

        @Bean
        RecordingPdp recordingPdp() {
            return new RecordingPdp();
        }
    }

    static class RecordingPdp implements PolicyDecisionPoint {

        final List<AuthzRequest> requests = new CopyOnWriteArrayList<>();
        volatile boolean decision = true;

        @Override
        public AuthzResponse evaluate(AuthzRequest request) {
            requests.add(request);
            return new AuthzResponse(decision);
        }

        @Override
        public String getType() {
            return "stub";
        }
    }
}
