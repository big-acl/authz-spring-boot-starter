package com.bigacl.authz.test.context;

import com.bigacl.authz.core.pdp.PolicyEvaluationException;
import com.bigacl.authz.core.pdp.PolicyEvaluationException.ErrorCode;
import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.MockOutcome;
import com.bigacl.authz.test.RecordedEvaluation;
import com.bigacl.authz.test.WithMockPermission;
import com.bigacl.authz.test.context.app.FixtureDocumentService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.test.context.support.WithMockUser;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The annotation used as an application would, in strict mode.
 */
@SpringBootTest
@AutoConfigureMockAuthz
@WithMockUser("alice")
@WithMockPermission(action = "read", resourceType = "Document", resourceId = "shared")
class WithMockPermissionIntegrationTests {

    @Autowired
    MockAuthz authz;

    @Autowired
    FixtureDocumentService documentService;

    private String readInBeforeEach;

    @BeforeEach
    void rulesDeclaredByAnnotationAreAlreadyInPlace() {
        try {
            readInBeforeEach = documentService.read("shared");
        } catch (AccessDeniedException denied) {
            readInBeforeEach = null;
        }
    }

    @Test
    void aClassLevelRuleAppliesToEveryTestAndIsVisibleFromBeforeEach() {
        assertThat(readInBeforeEach).isEqualTo("document content");
        authz.verify().resource("Document", "shared").once();
    }

    @Test
    @WithMockPermission(action = "read", resourceType = "Document", resourceId = "42")
    void aMethodLevelPermitLetsTheCallReturn() {
        assertThat(documentService.read("42")).isEqualTo("document content");
    }

    @Test
    @WithMockPermission(subject = "alice", action = "read", resourceType = "Document", resourceId = "42",
            outcome = MockOutcome.DENY, reason = "archived")
    void aMethodLevelDenyRefusesTheCallAndCarriesItsReason() {
        assertThatThrownBy(() -> documentService.read("42")).isInstanceOf(AccessDeniedException.class);

        assertThat(authz.evaluations().get(1).response().getReason()).isEqualTo("archived");
    }

    @Test
    @WithMockPermission(resourceType = "Document", resourceId = "42", outcome = MockOutcome.UNAVAILABLE)
    void anUnavailablePdpRefusesTheCallWhenTheApplicationFailsClosed() {
        assertThatThrownBy(() -> documentService.read("42")).isInstanceOf(AccessDeniedException.class);

        authz.verify().resource("Document", "42").failed();
        assertThat(errorCodeOf(1)).isEqualTo(ErrorCode.CONNECTION_ERROR);
    }

    @Test
    @WithMockPermission(resourceType = "Document", resourceId = "42", outcome = MockOutcome.TIMEOUT)
    void aTimeoutRefusesTheCallWhenTheApplicationFailsClosed() {
        assertThatThrownBy(() -> documentService.read("42")).isInstanceOf(AccessDeniedException.class);

        authz.verify().resource("Document", "42").failed();
        assertThat(errorCodeOf(1)).isEqualTo(ErrorCode.TIMEOUT);
    }

    @Test
    @WithMockPermission(action = "read", resourceType = "Document", resourceId = "1")
    @WithMockPermission(action = "read", resourceType = "Document", resourceId = "2")
    void severalAnnotationsAreAllInstalled() {
        assertThat(documentService.read("1")).isEqualTo("document content");
        assertThat(documentService.read("2")).isEqualTo("document content");
    }

    @Test
    @WithMockPermission(resourceType = "Document", resourceId = "shared", outcome = MockOutcome.DENY)
    void aMethodLevelRuleOverridesAClassLevelRule() {
        // the read made in @BeforeEach was already answered by the method-level rule
        assertThat(readInBeforeEach).isNull();
        assertThat(authz.evaluations()).singleElement()
                .extracting(RecordedEvaluation::matchedRule).isEqualTo("resource=Document/shared → DENY");
    }

    @Test
    @WithMockPermission(resourceType = "Document", resourceId = "42", outcome = MockOutcome.DENY)
    void aFluentRuleOverridesAMethodLevelRule() {
        assertThatThrownBy(() -> documentService.read("42")).isInstanceOf(AccessDeniedException.class);

        authz.when().resource("Document", "42").thenPermit();

        assertThat(documentService.read("42")).isEqualTo("document content");
    }

    @Test
    @WithMockPermission(action = "never-asked", lenient = true)
    void aLenientMethodLevelRuleMayBeUnused() {
    }

    @Nested
    @WithMockPermission(action = "read", resourceType = "Document", resourceId = "nested")
    class InANestedClass {

        @Test
        void theRulesOfTheEnclosingClassAndOfTheNestedClassApply() {
            assertThat(documentService.read("nested")).isEqualTo("document content");
            authz.verify().resource("Document", "shared").once();
        }
    }

    private ErrorCode errorCodeOf(int evaluation) {
        return ((PolicyEvaluationException) authz.evaluations().get(evaluation).error()).getErrorCode();
    }
}
