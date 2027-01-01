package com.bigacl.authz.test;

import com.bigacl.authz.test.context.AutoConfigureMockAuthz;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Repeatable;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Declares what the simulated PDP answers during a test, next to the identity of the caller:
 * <pre>{@code
 * @Test
 * @WithMockUser("alice")
 * @WithMockPermission(action = "read", resourceType = "Document", resourceId = "doc-001")
 * void ownerCanRead() { ... }
 *
 * @Test
 * @WithMockUser("bob")
 * @WithMockPermission(action = "delete", resourceType = "Document", outcome = MockOutcome.DENY)
 * void deletionIsRefused() { ... }
 * }</pre>
 * An attribute left empty does not constrain the rule; with no criteria at all, every
 * request is matched. The annotation is repeatable.
 * <p>
 * On a test method, the rule applies to that test and must be matched by at least one
 * request, unless {@link #lenient()} is set. On a class, it applies to every test of the
 * class, of its subclasses and of its {@code @Nested} classes, and may remain unused.
 * <p>
 * Rules are installed before {@code @BeforeEach} methods, class-level ones first. As the
 * most recently declared matching rule answers, a method-level rule overrides a class-level
 * one, and a rule declared with {@link MockAuthz#when()} overrides both.
 * <p>
 * Requires {@link AutoConfigureMockAuthz} on the test class. Matching a request without
 * resource id, other PDP errors and anything richer are available through {@link MockAuthz}.
 */
@Target({ElementType.TYPE, ElementType.METHOD})
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Inherited
@Repeatable(WithMockPermissions.class)
public @interface WithMockPermission {

    /**
     * The subject id, for example the user name given to {@code @WithMockUser}.
     */
    String subject() default "";

    /**
     * The subject type.
     */
    String subjectType() default "";

    /**
     * The action name, that is the permission given to {@code hasPermission()}.
     */
    String action() default "";

    /**
     * The resource type.
     */
    String resourceType() default "";

    /**
     * The resource id. Requires {@link #resourceType()}.
     */
    String resourceId() default "";

    /**
     * What the PDP answers.
     */
    MockOutcome outcome() default MockOutcome.PERMIT;

    /**
     * The reason given with a {@link MockOutcome#DENY}.
     */
    String reason() default "";

    /**
     * On a test method, declares that the rule may legitimately never be matched. A
     * class-level rule always may.
     */
    boolean lenient() default false;
}
