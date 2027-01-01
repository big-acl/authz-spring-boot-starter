package com.bigacl.authz.test.nomethodsecurity;

import com.bigacl.authz.test.context.app.FixtureDocumentService;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.annotation.Import;

/**
 * An application that forgot {@code @EnableMethodSecurity}: its {@code @PreAuthorize}
 * annotations are not enforced.
 */
@SpringBootConfiguration
@EnableAutoConfiguration
@Import(FixtureDocumentService.class)
public class NoMethodSecurityApplication {
}
