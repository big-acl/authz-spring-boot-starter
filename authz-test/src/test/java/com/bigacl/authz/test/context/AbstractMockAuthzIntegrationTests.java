package com.bigacl.authz.test.context;

import com.bigacl.authz.autoconfigure.AuthzPermissionEvaluator;
import com.bigacl.authz.core.cache.AuthzCacheProvider;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.MockPolicyDecisionPoint;
import com.bigacl.authz.test.context.app.FixtureDocumentService;
import com.bigacl.authz.test.internal.MockAuthzStateHolder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.test.context.support.WithMockUser;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Checks shared by every configuration: whatever the application selects, the mock is the
 * only PDP, the real PEP is wired to it, and rules declared through {@link MockAuthz} decide.
 */
abstract class AbstractMockAuthzIntegrationTests {

    @Autowired
    ApplicationContext context;

    @Autowired
    Environment environment;

    @Autowired
    MockAuthz authz;

    @Autowired
    FixtureDocumentService documentService;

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
    void theMockIsTheOnlyPolicyDecisionPoint() {
        assertThat(context.getBeansOfType(PolicyDecisionPoint.class))
                .containsOnlyKeys("mockPolicyDecisionPoint")
                .allSatisfy((name, pdp) -> assertThat(pdp).isInstanceOf(MockPolicyDecisionPoint.class));
    }

    @Test
    void theApplicationSettingsAreOverridden() {
        assertThat(environment.getProperty("authz.pdp.type")).isEqualTo("mock");
        assertThat(environment.getProperty("authz.enabled")).isEqualTo("true");
        assertThat(environment.getProperty("authz.cache.enabled")).isEqualTo("false");
    }

    @Test
    void theRealPermissionEvaluatorIsWiredAndTheDecisionCacheIsOff() {
        assertThat(context.getBean(PermissionEvaluator.class)).isInstanceOf(AuthzPermissionEvaluator.class);
        assertThat(context.getBeansOfType(AuthzCacheProvider.class)).isEmpty();
    }

    @Test
    @WithMockUser("alice")
    void aPermitRuleLetsTheSecuredCallReturn() {
        authz.when().action("read").resource("Document", "42").thenPermit();

        assertThat(documentService.read("42")).isEqualTo("document content");

        assertThat(authz.requests()).singleElement().satisfies(request -> {
            assertThat(request.subject().id()).isEqualTo("alice");
            assertThat(request.action().name()).isEqualTo("read");
            assertThat(request.resource().type()).isEqualTo("Document");
            assertThat(request.resource().id()).isEqualTo("42");
        });
    }

    @Test
    @WithMockUser("alice")
    void aDenyRuleIsEnforced() {
        authz.when().action("read").resource("Document", "42").thenDeny();

        assertThatThrownBy(() -> documentService.read("42")).isInstanceOf(AccessDeniedException.class);
        authz.verify().resource("Document", "42").once();
    }

    @Test
    @WithMockUser("alice")
    void theDecisionCacheDoesNotHideRepeatedChecks() {
        authz.permitAll();

        documentService.read("42");
        documentService.read("42");

        authz.verify().resource("Document", "42").times(2);
    }
}
