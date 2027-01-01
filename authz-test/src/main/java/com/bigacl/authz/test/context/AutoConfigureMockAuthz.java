package com.bigacl.authz.test.context;

import com.bigacl.authz.test.MockAuthz;
import com.bigacl.authz.test.Strictness;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Replaces the Policy Decision Point of a Spring test context with a simulated one, while
 * the rest of the enforcement stays real: method security, the permission evaluator,
 * subject resolution, resource conversion and context.
 * <pre>{@code
 * @SpringBootTest
 * @AutoConfigureMockAuthz
 * class DocumentServiceAuthzTests {
 *
 *     @Autowired MockAuthz authz;
 * }
 * }</pre>
 * No property, profile or test configuration is needed. In the test context:
 * <ul>
 * <li>the PDP connectors are disabled, whatever the application configuration selects, so
 * no real PDP can be called;</li>
 * <li>the decision cache is disabled, so every authorization check reaches the simulated
 * PDP;</li>
 * <li>a {@link MockAuthz} bean is available to declare what the PDP answers and to verify
 * what it was asked.</li>
 * </ul>
 * The annotation can be placed on a test class, on a superclass, on the enclosing class of
 * a {@code @Nested} test, or on another annotation. It works with {@code @SpringBootTest}
 * and with slice tests such as {@code @WebMvcTest}. Test classes that use it on the same
 * configuration share one application context.
 * <p>
 * The context fails to start, with an explanation, when tests would not run against the
 * simulated PDP: another PDP bean is present (see {@link #allowOtherPdpBeans()}), the real
 * permission evaluator is not wired, or the application declares its own decision cache.
 * <p>
 * Each test starts with no rule and no recorded request. By default a test fails at its end
 * when a request matched no rule or when a rule was never matched: see {@link #strictness()}.
 * <p>
 * Method security is not enabled on behalf of the application: in a slice test, import the
 * configuration class that carries {@code @EnableMethodSecurity}.
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Inherited
// Resolved from META-INF/spring/com.bigacl.authz.test.context.AutoConfigureMockAuthz.imports
@ImportAutoConfiguration
public @interface AutoConfigureMockAuthz {

    /**
     * The strictness the tests of the class start with. A test can relax it for itself
     * with {@link MockAuthz#lenient()}.
     * <p>
     * Test classes that differ only by this attribute still share one application context.
     */
    Strictness strictness() default Strictness.STRICT;

    /**
     * Whether the test context may contain {@code PolicyDecisionPoint} beans other than the
     * simulated one, typically a bean the application declares unconditionally.
     * <p>
     * By default such a context fails to start, because code that injects one of these
     * beans would call a real PDP. With {@code true} a warning is logged instead; the
     * simulated PDP stays the primary bean, so the PEP still uses it.
     * <p>
     * Test classes that differ by this attribute do not share an application context.
     */
    boolean allowOtherPdpBeans() default false;
}
