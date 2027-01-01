package com.bigacl.authz.test.context;

import com.bigacl.authz.test.MockOutcome;
import com.bigacl.authz.test.WithMockPermission;
import com.bigacl.authz.test.internal.Rule;
import com.bigacl.authz.test.internal.RuleOrigin;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

/**
 * From annotations to rules, without a Spring context. The annotated classes below are
 * only read, never executed.
 */
class WithMockPermissionRulesTests {

    // --- attributes

    static class Attributes {

        @WithMockPermission
        void nothing() {
        }

        @WithMockPermission(subject = "alice")
        void subject() {
        }

        @WithMockPermission(subjectType = "service")
        void subjectType() {
        }

        @WithMockPermission(subjectType = "user", subject = "alice")
        void subjectTypeAndId() {
        }

        @WithMockPermission(action = "read")
        void action() {
        }

        @WithMockPermission(resourceType = "Document")
        void resourceType() {
        }

        @WithMockPermission(resourceType = "Document", resourceId = "1")
        void resourceTypeAndId() {
        }

        @WithMockPermission(subject = "alice", action = "read", resourceType = "Document", resourceId = "1")
        void everything() {
        }

        @WithMockPermission(outcome = MockOutcome.DENY)
        void deny() {
        }

        @WithMockPermission(outcome = MockOutcome.DENY, reason = "archived")
        void denyWithReason() {
        }

        @WithMockPermission(outcome = MockOutcome.UNAVAILABLE)
        void unavailable() {
        }

        @WithMockPermission(outcome = MockOutcome.TIMEOUT)
        void timeout() {
        }

        @WithMockPermission(lenient = true)
        void lenient() {
        }
    }

    @Test
    void eachAttributeNarrowsTheRuleAndAnEmptyOneDoesNot() {
        assertThat(ruleOf("nothing")).isEqualTo("any request → PERMIT");
        assertThat(ruleOf("subject")).isEqualTo("subject=*/alice → PERMIT");
        assertThat(ruleOf("subjectType")).isEqualTo("subject=service → PERMIT");
        assertThat(ruleOf("subjectTypeAndId")).isEqualTo("subject=user/alice → PERMIT");
        assertThat(ruleOf("action")).isEqualTo("action=read → PERMIT");
        assertThat(ruleOf("resourceType")).isEqualTo("resource=Document → PERMIT");
        assertThat(ruleOf("resourceTypeAndId")).isEqualTo("resource=Document/1 → PERMIT");
        assertThat(ruleOf("everything")).isEqualTo("subject=*/alice, action=read, resource=Document/1 → PERMIT");
    }

    @Test
    void eachOutcomeGivesItsAnswer() {
        assertThat(ruleOf("deny")).isEqualTo("any request → DENY");
        assertThat(ruleOf("denyWithReason")).isEqualTo("any request → DENY (archived)");
        assertThat(ruleOf("unavailable")).isEqualTo("any request → ERROR CONNECTION_ERROR");
        assertThat(ruleOf("timeout")).isEqualTo("any request → ERROR TIMEOUT");
    }

    @Test
    void aMethodLevelRuleIsStrictUnlessMarkedLenientAndKnowsItsMethod() throws Exception {
        assertThat(rules(Attributes.class, "action")).singleElement().satisfies(rule -> {
            assertThat(rule.isLenient()).isFalse();
            assertThat(rule.origin()).isEqualTo(RuleOrigin.METHOD_ANNOTATION);
            assertThat(rule.declarationSite())
                    .isEqualTo("@WithMockPermission on WithMockPermissionRulesTests$Attributes#action");
        });
        assertThat(rules(Attributes.class, "lenient")).singleElement().extracting(Rule::isLenient).isEqualTo(true);
    }

    // --- several annotations, meta-annotations

    @Target({ElementType.TYPE, ElementType.METHOD})
    @Retention(RetentionPolicy.RUNTIME)
    @WithMockPermission(action = "read", resourceType = "Document")
    @interface CanReadDocuments {
    }

    static class Repeated {

        @WithMockPermission(action = "first")
        @WithMockPermission(action = "second")
        @WithMockPermission(action = "third")
        void repeated() {
        }

        @CanReadDocuments
        void composed() {
        }

        @CanReadDocuments
        @WithMockPermission(action = "write")
        void composedAndDirect() {
        }
    }

    @Test
    void repeatedAnnotationsAreAllInstalledInSourceOrder() throws Exception {
        assertThat(rules(Repeated.class, "repeated")).extracting(Rule::describe)
                .containsExactly("action=first → PERMIT", "action=second → PERMIT", "action=third → PERMIT");
    }

    @Test
    void theAnnotationCanBeUsedAsAMetaAnnotation() throws Exception {
        assertThat(rules(Repeated.class, "composed")).extracting(Rule::describe)
                .containsExactly("action=read, resource=Document → PERMIT");
        assertThat(rules(Repeated.class, "composedAndDirect")).extracting(Rule::describe)
                .containsExactlyInAnyOrder("action=read, resource=Document → PERMIT", "action=write → PERMIT");
    }

    // --- classes

    @WithMockPermission(action = "base")
    static class Base {
    }

    @WithMockPermission(action = "outer", lenient = false)
    @CanReadDocuments
    class Outer extends Base {

        @WithMockPermission(action = "method")
        void test() {
        }

        @Nested
        @WithMockPermission(action = "inner")
        class Inner {

            @WithMockPermission(action = "method")
            void test() {
            }
        }
    }

    @Test
    void classLevelRulesComeFirstFromTheFarthestClassAndAreAlwaysLenient() throws Exception {
        List<Rule> rules = rules(Outer.class, "test");

        assertThat(rules).extracting(Rule::describe).containsExactlyInAnyOrder(
                "action=base → PERMIT", "action=outer → PERMIT", "action=read, resource=Document → PERMIT",
                "action=method → PERMIT");
        assertThat(rules.get(0).describe()).isEqualTo("action=base → PERMIT");
        assertThat(rules.get(3).describe()).isEqualTo("action=method → PERMIT");
        assertThat(rules).extracting(Rule::isLenient).containsExactly(true, true, true, false);
        assertThat(rules).extracting(Rule::origin).containsExactly(RuleOrigin.CLASS_ANNOTATION,
                RuleOrigin.CLASS_ANNOTATION, RuleOrigin.CLASS_ANNOTATION, RuleOrigin.METHOD_ANNOTATION);
        assertThat(rules.get(0).declarationSite()).isEqualTo("@WithMockPermission on WithMockPermissionRulesTests$Base");
    }

    @Test
    void theRulesOfEnclosingClassesApplyToNestedTests() throws Exception {
        List<Rule> rules = rules(Outer.Inner.class, "test");

        assertThat(rules).extracting(Rule::describe).startsWith("action=base → PERMIT")
                .endsWith("action=inner → PERMIT", "action=method → PERMIT")
                .contains("action=outer → PERMIT", "action=read, resource=Document → PERMIT")
                .hasSize(5);
    }

    @Test
    void presenceIsDetectedOnMethodsAndClasses() throws Exception {
        assertThat(WithMockPermissionRules.isDeclaredFor(Attributes.class, Attributes.class.getDeclaredMethod("action")))
                .isTrue();
        assertThat(WithMockPermissionRules.isDeclaredFor(Outer.Inner.class, Object.class.getMethod("toString")))
                .isTrue();
        assertThat(WithMockPermissionRules.isDeclaredFor(Repeated.class, Object.class.getMethod("toString")))
                .isFalse();
    }

    // --- misuse

    static class Misuse {

        @WithMockPermission(resourceId = "1")
        void idWithoutType() {
        }

        @WithMockPermission(reason = "because")
        void reasonWithoutDeny() {
        }
    }

    @Test
    void aResourceIdWithoutResourceTypeIsRejected() {
        assertThatIllegalStateException().isThrownBy(() -> rules(Misuse.class, "idWithoutType")).withMessage(
                "authz-test: @WithMockPermission on WithMockPermissionRulesTests$Misuse#idWithoutType sets resourceId"
                        + " (\"1\") without resourceType. A resource id only has a meaning within a resource type.");
    }

    @Test
    void aReasonWithAnotherOutcomeThanDenyIsRejected() {
        assertThatIllegalStateException().isThrownBy(() -> rules(Misuse.class, "reasonWithoutDeny")).withMessage(
                "authz-test: @WithMockPermission on WithMockPermissionRulesTests$Misuse#reasonWithoutDeny sets a reason"
                        + " with outcome PERMIT. A reason is only given with outcome = MockOutcome.DENY.");
    }

    // --- helpers

    private static String ruleOf(String method) {
        try {
            List<Rule> rules = rules(Attributes.class, method);
            assertThat(rules).hasSize(1);
            return rules.get(0).describe();
        } catch (NoSuchMethodException e) {
            throw new AssertionError(e);
        }
    }

    private static List<Rule> rules(Class<?> testClass, String method) throws NoSuchMethodException {
        return WithMockPermissionRules.of(testClass, testClass.getDeclaredMethod(method));
    }
}
