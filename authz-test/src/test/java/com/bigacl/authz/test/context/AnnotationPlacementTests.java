package com.bigacl.authz.test.context;

import com.bigacl.authz.core.pdp.PolicyDecisionPoint;
import com.bigacl.authz.test.MockPolicyDecisionPoint;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Where {@link AutoConfigureMockAuthz} can be placed other than on the test class itself.
 */
class AnnotationPlacementTests {

    @SpringBootTest
    @AutoConfigureMockAuthz
    abstract static class AnnotatedBase {

        @Autowired
        ApplicationContext context;

        void assertTheMockIsActive() {
            assertThat(context.getBean(PolicyDecisionPoint.class)).isInstanceOf(MockPolicyDecisionPoint.class);
        }
    }

    @Nested
    class OnASuperclass extends AnnotatedBase {

        @Test
        void theMockIsActive() {
            assertTheMockIsActive();
        }
    }

    @Target(ElementType.TYPE)
    @Retention(RetentionPolicy.RUNTIME)
    @SpringBootTest
    @AutoConfigureMockAuthz
    @interface SecuredServiceTest {
    }

    @Nested
    @SecuredServiceTest
    class OnAMetaAnnotation {

        @Autowired
        ApplicationContext context;

        @Test
        void theMockIsActive() {
            assertThat(context.getBean(PolicyDecisionPoint.class)).isInstanceOf(MockPolicyDecisionPoint.class);
        }
    }

    @Nested
    @SpringBootTest
    @AutoConfigureMockAuthz
    class OnAnEnclosingClass {

        @Nested
        class Inner {

            @Autowired
            ApplicationContext context;

            @Test
            void theMockIsActive() {
                assertThat(context.getBean(PolicyDecisionPoint.class)).isInstanceOf(MockPolicyDecisionPoint.class);
            }
        }
    }
}
