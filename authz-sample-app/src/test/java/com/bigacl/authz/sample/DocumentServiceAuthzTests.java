package com.bigacl.authz.sample;

import com.bigacl.authz.sample.model.Document;
import com.bigacl.authz.sample.service.DocumentService;
import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.MockOutcome;
import com.bigacl.authz.test.WithMockPermission;
import com.bigacl.authz.test.context.AutoConfigureMockAuthz;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.test.context.support.WithMockUser;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Authorization behaviour of {@link DocumentService}, with the PDP simulated by
 * {@code authz-test}: no OPA is running. The rest of the enforcement is the real one.
 */
@SpringBootTest
@AutoConfigureMockAuthz
class DocumentServiceAuthzTests {

    @Autowired
    DocumentService documentService;

    @Autowired
    MockAuthz authz;

    // --- decisions declared by annotation

    @Test
    @WithMockUser("alice")
    @WithMockPermission(action = "read", resourceType = "Document", resourceId = "doc-001")
    void aPermittedUserReadsTheDocument() {
        assertThat(documentService.getById("doc-001").getTitle()).isEqualTo("Public Document");
    }

    @Test
    @WithMockUser("bob")
    @WithMockPermission(action = "delete", resourceType = "Document", outcome = MockOutcome.DENY)
    void deletionIsRefused() {
        assertThatThrownBy(() -> documentService.delete("doc-001")).isInstanceOf(AccessDeniedException.class);

        assertThat(documentService.findAll()).extracting(Document::getId).contains("doc-001");
    }

    // --- decisions declared in the test

    @Test
    @WithMockUser("bob")
    void bobReadsEveryDocumentButCannotUpdateTheOnesOfAlice() {
        authz.when().subject("bob").action("read").resource("Document").thenPermit();
        authz.when().subject("bob").action("write").resource("Document", "doc-002").thenDeny("not the owner");

        assertThat(documentService.getById("doc-002").getTitle()).isEqualTo("Confidential Report");
        assertThatThrownBy(() -> documentService.update("doc-002", new Document()))
                .isInstanceOf(AccessDeniedException.class);

        authz.verify().subject("bob").action("read").resource("Document", "doc-002").once();
        authz.verify().subject("bob").action("write").resource("Document", "doc-002").once();
        authz.verifyNoMoreInteractions();
    }

    @Test
    @WithMockUser("alice")
    void creationIsCheckedOnTheResourceTypeWithoutId() {
        authz.when().action("create").resourceWithoutId("Document").thenPermit();
        Document draft = new Document();
        draft.setTitle("Draft");

        Document created = documentService.create(draft, "alice");

        assertThat(created.getId()).isNotNull();
        assertThat(created.getOwnerId()).isEqualTo("alice");
    }

    // --- @PostAuthorize on the returned document

    @Test
    @WithMockUser("bob")
    void findByIdAsksForTheDocumentItselfWithItsProperties() {
        authz.when().action("read").resource("Document", "doc-002").thenPermit();

        assertThat(documentService.findById("doc-002")).isPresent();

        assertThat(authz.requests()).singleElement().satisfies(request -> {
            // from the subject resolver of the starter
            assertThat(request.subject().type()).isEqualTo("user");
            assertThat(request.subject().id()).isEqualTo("bob");
            // from DocumentResourceConverter
            assertThat(request.resource().properties())
                    .containsEntry("owner_id", "alice")
                    .containsEntry("department", "Engineering")
                    .containsEntry("confidential", true);
        });
    }

    @Test
    @WithMockUser("bob")
    void findByIdIsRefusedWhenThePdpDenies() {
        authz.when().action("read").resource("Document", "doc-002").thenDeny();

        assertThatThrownBy(() -> documentService.findById("doc-002")).isInstanceOf(AccessDeniedException.class);
    }

    @Test
    @WithMockUser("bob")
    void findByIdLetsAnUnknownDocumentThroughWithoutAskingThePdp() {
        assertThat(documentService.findById("unknown")).isEmpty();

        authz.verifyNoInteractions();
    }

    // --- PDP outage, with the default authz.fail-closed=true

    @Test
    @WithMockUser("alice")
    void anOutageOfThePdpRefusesAccess() {
        authz.when().resource("Document").thenUnavailable();

        assertThatThrownBy(() -> documentService.getById("doc-001")).isInstanceOf(AccessDeniedException.class);

        authz.verify().action("read").resource("Document", "doc-001").failed();
    }

    // --- no authentication

    @Test
    void aCallWithoutAuthenticationNeverReachesThePdp() {
        assertThatThrownBy(() -> documentService.getById("doc-001"))
                .isInstanceOf(AuthenticationCredentialsNotFoundException.class);

        authz.verifyNoInteractions();
    }
}
