package com.bigacl.authz.sample;

import com.bigacl.authz.sample.service.DocumentService;
import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.context.AutoConfigureMockAuthz;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.test.context.support.WithMockUser;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * What the application does during a PDP outage when it is configured to fail open.
 */
@SpringBootTest(properties = "authz.fail-closed=false")
@AutoConfigureMockAuthz
class DocumentServiceFailOpenAuthzTests {

    @Autowired
    DocumentService documentService;

    @Autowired
    MockAuthz authz;

    @Test
    @WithMockUser("alice")
    void anOutageOfThePdpGrantsAccess() {
        authz.when().resource("Document").thenUnavailable();

        assertThat(documentService.getById("doc-001").getTitle()).isEqualTo("Public Document");

        authz.verify().action("read").resource("Document", "doc-001").failed();
    }

    @Test
    @WithMockUser("alice")
    void aTimeoutOfThePdpGrantsAccess() {
        authz.when().resource("Document").thenTimeout();

        assertThat(documentService.getById("doc-001")).isNotNull();

        authz.verify().failed();
    }

    @Test
    @WithMockUser("alice")
    void anExplicitDenialIsStillEnforced() {
        authz.when().resource("Document").thenDeny();

        assertThatThrownBy(() -> documentService.getById("doc-001")).isInstanceOf(AccessDeniedException.class);
    }
}
