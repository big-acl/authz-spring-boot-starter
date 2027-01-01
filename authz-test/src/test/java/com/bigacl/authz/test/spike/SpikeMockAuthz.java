package com.bigacl.authz.test.spike;

import org.springframework.boot.autoconfigure.ImportAutoConfiguration;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Integration check only: registers a {@link StubPolicyDecisionPoint} in the test context.
 * <p>
 * {@code @ImportAutoConfiguration} without classes is resolved from
 * {@code META-INF/spring/com.bigacl.authz.test.spike.SpikeMockAuthz.imports}, which lists
 * {@code AuthzAutoConfiguration} so that the PEP is also present in slice tests.
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Inherited
@ImportAutoConfiguration
public @interface SpikeMockAuthz {

    /**
     * Whether {@code authz.pdp.type} is forced to a value no connector recognises.
     * With {@code false}, connectors are only held back by the presence of the stub bean.
     */
    boolean forcePdpType() default true;
}
