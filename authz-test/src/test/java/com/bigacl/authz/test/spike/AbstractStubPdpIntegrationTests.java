package com.bigacl.authz.test.spike;

import com.bigacl.authz.autoconfigure.AuthzPermissionEvaluator;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.test.spike.app.FixtureDocumentService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.test.context.support.WithMockUser;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Checks shared by every configuration: whatever connector the application selects, the
 * stub is the only PDP and the real PEP is wired to it.
 */
abstract class AbstractStubPdpIntegrationTests {

    @Autowired
    ApplicationContext context;

    @Autowired
    StubPolicyDecisionPoint pdp;

    @Autowired
    FixtureDocumentService documentService;

    @BeforeEach
    void reset() {
        pdp.requests.clear();
        pdp.decision = true;
    }

    @Test
    void theStubIsTheOnlyPolicyDecisionPoint() {
        assertThat(context.getBeansOfType(PolicyDecisionPoint.class).values()).containsExactly(pdp);
    }

    @Test
    void theRealPermissionEvaluatorIsWired() {
        assertThat(context.getBean(PermissionEvaluator.class)).isInstanceOf(AuthzPermissionEvaluator.class);
    }

    @Test
    @WithMockUser("alice")
    void methodSecurityGoesThroughTheStub() {
        assertThat(documentService.read("42")).isEqualTo("document content");

        assertThat(pdp.requests).singleElement().satisfies(request -> {
            assertThat(request.subject().id()).isEqualTo("alice");
            assertThat(request.action().name()).isEqualTo("read");
            assertThat(request.resource().type()).isEqualTo("Document");
            assertThat(request.resource().id()).isEqualTo("42");
        });
    }

    @Test
    @WithMockUser("alice")
    void aDenyFromTheStubIsEnforced() {
        pdp.decision = false;

        assertThatThrownBy(() -> documentService.read("42")).isInstanceOf(AccessDeniedException.class);
    }
}
